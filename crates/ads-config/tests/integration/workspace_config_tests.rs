use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use ads_config::{
    CONFIG_SCHEMA_VERSION, ConfigError, ConnectionConfig, JobConfig, KeyProviderSetting,
    MaskConfig, MemoryProfileSetting, ReadPlanSetting, SCAN_INDEX_SCHEMA_VERSION,
    SCAN_META_SCHEMA_VERSION, SCAN_SPEC_FILE_NAME, SCAN_SPEC_SCHEMA_VERSION, ScanIndexEntry,
    ScanPackSnapshot, ScanProfileConfig, ScanProfileSetting, ScanSpec, ScanSpecSource, ScanTrigger,
    SecretRef, TargetPlatform, TrustConfig, UserSigBoundarySetting, UserSignatureConfig,
    WorkspaceConfig, WorkspaceMode, WorkspacePaths, WorkspaceStore, expand_tilde_with,
    validate_safe_id,
};
use ads_detect::{ScanProfile, UserSigBoundary};
use ads_mem::MemoryProfile;
use ads_reveal::KeyProviderConfig;
use ads_sink::ScanLifecycleState;
use ads_types::{ReadPlan, Severity};
use tempfile::TempDir;

fn env_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key: &str| map.get(key).cloned()
}

fn sample_entry(ulid: &str, started_at_ns: u64, status: ScanLifecycleState) -> ScanIndexEntry {
    ScanIndexEntry {
        scan_ulid: ulid.to_owned(),
        started_at_ns,
        finished_at_ns: matches!(status, ScanLifecycleState::Completed)
            .then_some(started_at_ns + 1_000),
        status,
        epoch: 0,
        scan_profile: String::from("default"),
        read_plan: ReadPlan::Full,
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        include_raw_values: false,
        targets: vec![String::from("/data/input")],
        display_name: None,
        retry_of_scan_ulid: None,
    }
}

fn write_scan_meta_json(scan_dir: &Path, entry: &ScanIndexEntry, extra_fields: bool) {
    fs::create_dir_all(scan_dir).expect("create scan dir");
    let mut obj = serde_json::json!({
        "schema_version": 1,
        "scan_ulid": entry.scan_ulid,
        "started_at_ns": entry.started_at_ns,
        "finished_at_ns": entry.finished_at_ns,
        "status": entry.status,
        "epoch": entry.epoch,
        "scan_profile": entry.scan_profile,
        "read_plan": entry.read_plan,
        "include_raw_values": entry.include_raw_values,
        "untrusted_packs_allowed": entry.untrusted_packs_allowed,
        "untrusted_pack_ids": entry.untrusted_pack_ids,
        "targets": entry.targets,
    });
    if extra_fields {
        let map = obj.as_object_mut().expect("json object");
        map.insert("key_id".to_owned(), serde_json::json!(vec![7u8; 32]));
        map.insert(
            "plan_fingerprint".to_owned(),
            serde_json::json!(vec![9u8; 32]),
        );
        map.insert("detector_manifest".to_owned(), serde_json::json!([]));
        map.insert(
            "distinct_spill_threshold_bytes".to_owned(),
            serde_json::json!(1_048_576),
        );
    }
    let bytes = serde_json::to_vec_pretty(&obj).expect("serialize meta.json");
    fs::write(scan_dir.join("meta.json"), bytes).expect("write meta.json");
}

#[test]
fn multi_process_worker_entrypoint() {
    let Some(ws_root) = std::env::var_os("ADS_TEST_MP_WORKSPACE") else {
        return;
    };
    let worker_id: usize = std::env::var("ADS_TEST_MP_WORKER_ID")
        .expect("worker id")
        .parse()
        .expect("parse worker id");
    let count: usize = std::env::var("ADS_TEST_MP_COUNT")
        .expect("worker count")
        .parse()
        .expect("parse worker count");
    let start_flag = PathBuf::from(std::env::var_os("ADS_TEST_MP_START_FLAG").expect("start flag"));

    while !start_flag.exists() {
        thread::sleep(Duration::from_millis(5));
    }

    let store = WorkspaceStore::portable(ws_root);
    for i in 0..count {
        let ulid = format!("01ARZ3NDEKTSV4RRFFQ69G5W{worker_id}{i:02}");
        let started_at_ns = 1_000_000 + (worker_id as u64) * 1_000 + (i as u64);
        let entry = sample_entry(&ulid, started_at_ns, ScanLifecycleState::Completed);
        store
            .register_scan(entry)
            .expect("register scan in child process");
    }
}

#[test]
fn concurrent_two_processes_register_40_scans_without_lost_updates() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let start_flag = temp.path().join("start.flag");
    let exe = std::env::current_exe().expect("current test exe");
    let worker_name = module_path!().split_once("::").map_or_else(
        || String::from("multi_process_worker_entrypoint"),
        |(_, rest)| format!("{rest}::multi_process_worker_entrypoint"),
    );

    let mut children = Vec::new();
    for worker_id in 0..2 {
        let child = Command::new(&exe)
            .arg("--exact")
            .arg(&worker_name)
            .arg("--nocapture")
            .env("ADS_TEST_MP_WORKSPACE", temp.path())
            .env("ADS_TEST_MP_WORKER_ID", worker_id.to_string())
            .env("ADS_TEST_MP_COUNT", "20")
            .env("ADS_TEST_MP_START_FLAG", &start_flag)
            .spawn()
            .expect("spawn child test process");
        children.push(child);
    }

    fs::write(&start_flag, b"go").expect("write start flag");

    for child in children {
        let output = child.wait_with_output().expect("wait for child process");
        assert!(
            output.status.success(),
            "child process failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let scans = store.list_scans().expect("list scans");
    assert_eq!(
        scans.len(),
        40,
        "expected all 40 scans without lost updates"
    );

    let unique_ulids: BTreeSet<&str> = scans.iter().map(|s| s.scan_ulid.as_str()).collect();
    assert_eq!(unique_ulids.len(), 40);
}

#[test]
fn concurrent_threads_stress_register_scans_without_lost_updates() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let threads = 8usize;
    let per_thread = 25usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();

    for tid in 0..threads {
        let root = temp.path().to_path_buf();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let store = WorkspaceStore::portable(root);
            barrier.wait();
            for i in 0..per_thread {
                let ulid = format!("01ARZ3NDEKTSV4RRFFQ6T{tid:02}{i:03}");
                let entry = sample_entry(
                    &ulid,
                    5_000 + (tid * 100 + i) as u64,
                    ScanLifecycleState::Completed,
                );
                store.register_scan(entry).expect("register scan in thread");
            }
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }

    let scans = store.list_scans().expect("list scans");
    assert_eq!(scans.len(), threads * per_thread);
}

#[test]
fn scan_index_auto_rebuilds_when_missing_or_corrupted() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let e1 = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5FA1",
        100,
        ScanLifecycleState::Completed,
    );
    let e2 = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5FA2",
        200,
        ScanLifecycleState::Paused { epoch: 1 },
    );
    let e3 = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5FA3",
        200,
        ScanLifecycleState::Running,
    );

    write_scan_meta_json(&store.paths().scans_dir().join(&e1.scan_ulid), &e1, true);
    write_scan_meta_json(&store.paths().scans_dir().join(&e2.scan_ulid), &e2, true);
    write_scan_meta_json(&store.paths().scans_dir().join(&e3.scan_ulid), &e3, false);

    // Also create a corrupt scan meta directory that must be skipped gracefully.
    let bad_dir = store.paths().scans_dir().join("01ARZ3NDEKTSV4RRFFQ69G5BAD");
    fs::create_dir_all(&bad_dir).expect("mkdir bad");
    fs::write(bad_dir.join("meta.json"), b"{not valid json").expect("write bad meta");

    // Wrong schema_version scan dir must also be skipped gracefully.
    let future_dir = store.paths().scans_dir().join("01ARZ3NDEKTSV4RRFFQ69G5FUT");
    fs::create_dir_all(&future_dir).expect("mkdir future");
    fs::write(
        future_dir.join("meta.json"),
        br#"{"schema_version": 99, "scan_ulid": "01ARZ3NDEKTSV4RRFFQ69G5FUT"}"#,
    )
    .expect("write future meta");

    // 1. Missing index.json -> auto-rebuild
    assert!(!store.paths().scan_index_file().exists());
    let scans = store.list_scans().expect("list scans auto-rebuilds");
    assert_eq!(scans.len(), 3);
    // Sorted by started_at_ns desc, then scan_ulid desc
    assert_eq!(scans[0].scan_ulid, e3.scan_ulid);
    assert_eq!(scans[1].scan_ulid, e2.scan_ulid);
    assert_eq!(scans[2].scan_ulid, e1.scan_ulid);
    assert!(store.paths().scan_index_file().is_file());

    // 2. Corrupt index.json -> auto-rebuild
    fs::write(store.paths().scan_index_file(), b"corrupted json!!!").expect("corrupt index");
    let found = store
        .get_scan(&e2.scan_ulid)
        .expect("get_scan auto-rebuilds")
        .expect("entry e2 present");
    assert_eq!(found.status, ScanLifecycleState::Paused { epoch: 1 });

    // 3. Empty index.json -> auto-rebuild
    fs::write(store.paths().scan_index_file(), b"").expect("truncate index");
    let scans_after_empty = store.list_scans().expect("rebuild from empty");
    assert_eq!(scans_after_empty.len(), 3);

    // 4. Wrong schema_version in index.json -> auto-rebuild
    fs::write(
        store.paths().scan_index_file(),
        br#"{"schema_version": 42, "entries": []}"#,
    )
    .expect("wrong schema_version index");
    let scans_after_ver = store.list_scans().expect("rebuild from wrong version");
    assert_eq!(scans_after_ver.len(), 3);
    let raw_index: serde_json::Value =
        serde_json::from_slice(&fs::read(store.paths().scan_index_file()).expect("read index"))
            .expect("parse rebuilt index");
    assert_eq!(raw_index["schema_version"], SCAN_INDEX_SCHEMA_VERSION);
}

#[test]
#[allow(clippy::too_many_lines)]
fn load_job_and_profile_by_id_and_external_path() {
    let ws_dir = TempDir::new().expect("ws dir");
    let ext_dir = TempDir::new().expect("ext dir");
    let store = WorkspaceStore::portable(ws_dir.path());
    store.init_dirs().expect("init dirs");

    let nightly_job = JobConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("nightly"),
        name: None,
        description: Some(String::from("Nightly PII sweep")),
        targets: vec![PathBuf::from("/srv/shares")],
        connection_id: None,
        selected_roots: Vec::new(),
        profile: Some(String::from("strict")),
        include_globs: vec![String::from("*.csv")],
        exclude_globs: vec![String::from("*.tmp")],
        max_file_size_bytes: Some(10_485_760),
        follow_symlinks: false,
        incremental: true,
        fail_on: Some(Severity::High),
        strict_errors: true,
        export_format: Some(String::from("sarif")),
        export_out: Some(PathBuf::from("/var/reports/nightly.sarif")),
        read_plan: None,
        ocr: None,
        archive_max_depth: None,
        disabled_packs: Vec::new(),
        load_profile: None,
    };
    store.save_job(&nightly_job).expect("save nightly job");

    let strict_profile = ScanProfileConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("strict"),
        name: None,
        description: Some(String::from("Strict high-recall profile")),
        scan_profile: ScanProfileSetting::HighRecall,
        read_plan: ReadPlanSetting::FastScan,
        enabled_detectors: vec![String::from("ru.inn.12")],
        disabled_detectors: vec![],
        enabled_categories: vec![String::from("pii")],
        disabled_categories: vec![],
        enabled_jurisdictions: vec![String::from("RU")],
        min_severity: Some(Severity::Medium),
        include_raw_values: false,
        store_context_radius: Some(64),
        fast_scan_sample_bytes: Some(65_536),
        stall_timeout_secs: Some(30),
        user_signatures: vec![UserSignatureConfig {
            key: String::from("custom.token"),
            literal: String::from("SECRET-KEY-"),
            severity: Severity::Critical,
            boundary_mode: UserSigBoundarySetting::WordPrefix,
            case_insensitive: true,
            mask_default: MaskConfig::keep_first(3, '*'),
            enabled: true,
        }],
        user_regexes: vec![],
        user_dictionaries: vec![],
        enabled_rule_groups: vec![],
    };
    store
        .save_profile(&strict_profile)
        .expect("save strict profile");

    // Load by ID
    let loaded_job = store.load_job("nightly").expect("load job by id");
    assert_eq!(loaded_job, nightly_job);

    let loaded_profile = store.load_profile("strict").expect("load profile by id");
    assert_eq!(loaded_profile, strict_profile);
    assert_eq!(
        ScanProfile::from(loaded_profile.scan_profile),
        ScanProfile::HighRecall
    );
    let sig = loaded_profile.user_signatures[0].to_user_signature();
    assert_eq!(sig.boundary_mode, UserSigBoundary::WordPrefix);
    assert!(sig.case_insensitive);

    // Load by external file path
    let external_job_path = ext_dir.path().join("custom-job.toml");
    fs::write(
        &external_job_path,
        r#"
schema_version = 1
id = "custom-external"
targets = ["/tmp/sample"]
follow_symlinks = true
"#,
    )
    .expect("write external job");

    let loaded_ext_job = store
        .load_job(external_job_path.to_str().expect("utf8 path"))
        .expect("load job by external path");
    assert_eq!(loaded_ext_job.id, "custom-external");
    assert!(loaded_ext_job.follow_symlinks);

    let external_profile_path = ext_dir.path().join("custom-profile.TOML");
    fs::write(
        &external_profile_path,
        r#"
schema_version = 1
id = "custom-prof"
scan_profile = "balanced"
read_plan = "full"
"#,
    )
    .expect("write external profile");

    let loaded_ext_profile = store
        .load_profile(external_profile_path.to_str().expect("utf8 path"))
        .expect("load profile by external path");
    assert_eq!(loaded_ext_profile.id, "custom-prof");

    // List profiles and jobs
    assert_eq!(store.list_jobs().expect("list jobs").len(), 1);
    assert_eq!(store.list_profiles().expect("list profiles").len(), 1);
}

#[test]
fn rejects_path_traversal_and_tilde_expansion() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    for bad_id in [
        "../evil",
        "..",
        ".",
        ".hidden",
        ".tmp1",
        "~nightly",
        "nightly.toml",
        "nightly.TOML",
        " leading",
        "trailing ",
        "a/b",
        r"a\b",
        "",
        "bad\0id",
        "foo..bar",
    ] {
        assert!(
            matches!(validate_safe_id(bad_id), Err(ConfigError::InvalidId { .. })),
            "expected InvalidId for {bad_id:?}"
        );
    }
    assert!(validate_safe_id("nightly-2026_v1").is_ok());

    let bad_job = JobConfig {
        id: String::from("../evil"),
        ..Default::default()
    };
    assert!(matches!(
        store.save_job(&bad_job),
        Err(ConfigError::InvalidId { .. })
    ));

    let evil_outside = temp.path().join("evil.toml");
    fs::write(&evil_outside, "schema_version = 1\nid = \"evil\"\n").expect("write evil");
    assert!(store.load_profile("../evil").is_err());

    let expanded = expand_tilde_with("~/jobs/nightly.toml", env_from(&[("HOME", "/home/alice")]));
    assert_eq!(expanded, PathBuf::from("/home/alice/jobs/nightly.toml"));
}

#[test]
fn rejects_unknown_fields_and_invalid_schema_version() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    fs::write(
        store.paths().config_file(),
        "schema_version = 1\nunknown_top_field = 123\n",
    )
    .expect("write bad config");
    assert!(matches!(
        store.load_or_default_config(),
        Err(ConfigError::TomlParse { .. })
    ));

    fs::write(
        store.paths().config_file(),
        "schema_version = 1\n[key_provider]\nmode = \"passphrase\"\npassphrase = \"secret\"\n",
    )
    .expect("write config with plaintext passphrase");
    assert!(matches!(
        store.load_or_default_config(),
        Err(ConfigError::TomlParse { .. })
    ));

    fs::write(
        store.paths().trust_file(),
        "schema_version = 1\nuse_builtin_keys = true\nextra_field = \"nope\"\n",
    )
    .expect("write bad trust.toml");
    assert!(matches!(
        store.load_or_default_trust(),
        Err(ConfigError::TomlParse { .. })
    ));

    fs::write(
        store.paths().profiles_dir().join("bad.toml"),
        "schema_version = 1\nid = \"bad\"\nrogue_field = true\n",
    )
    .expect("write bad profile");
    assert!(matches!(
        store.load_profile("bad"),
        Err(ConfigError::TomlParse { .. })
    ));

    fs::write(
        store.paths().jobs_dir().join("bad.toml"),
        "schema_version = 1\nid = \"bad\"\ntargets = [\"/tmp\"]\nrogue_field = true\n",
    )
    .expect("write bad job");
    assert!(matches!(
        store.load_job("bad"),
        Err(ConfigError::TomlParse { .. })
    ));

    fs::write(
        store.paths().config_file(),
        "schema_version = 2\nmemory_profile = \"balanced\"\nlocale = \"auto\"\n",
    )
    .expect("write config v2");
    assert!(matches!(
        store.load_or_default_config(),
        Err(ConfigError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 2,
            ..
        })
    ));
}

#[test]
fn portable_workspace_paths_respect_priority() {
    let cli_override = PathBuf::from("/opt/custom-ws");
    assert_eq!(
        WorkspaceMode::resolve_portable_with_env(
            Some(&cli_override),
            env_from(&[("ADS_WORKSPACE", "/env/ws")])
        ),
        WorkspaceMode::Portable { root: cli_override }
    );
    assert_eq!(
        WorkspaceMode::resolve_portable_with_env(None, env_from(&[("ADS_WORKSPACE", "/env/ws")])),
        WorkspaceMode::Portable {
            root: PathBuf::from("/env/ws")
        }
    );
    assert_eq!(
        WorkspaceMode::resolve_portable_with_env(None, env_from(&[])),
        WorkspaceMode::Portable {
            root: PathBuf::from("data")
        }
    );
    assert_eq!(
        WorkspaceMode::resolve_portable_with_env(
            Some(Path::new("")),
            env_from(&[("ADS_WORKSPACE", "/env/ws")])
        ),
        WorkspaceMode::Portable {
            root: PathBuf::from("/env/ws")
        }
    );
    assert_eq!(
        WorkspaceMode::resolve_with_env(
            Some(Path::new("")),
            true,
            TargetPlatform::LinuxUnix,
            env_from(&[("HOME", "/home/bob")]),
        )
        .expect("resolve installed when cli_workspace is empty"),
        WorkspaceMode::Installed {
            config_dir: PathBuf::from("/home/bob/.config/angryscan"),
            data_dir: PathBuf::from("/home/bob/.local/share/angryscan"),
        }
    );
}

#[test]
fn installed_workspace_paths_resolve_across_platforms() {
    let xdg = WorkspaceMode::resolve_installed_for(
        TargetPlatform::LinuxUnix,
        env_from(&[
            ("XDG_CONFIG_HOME", "/xdg/cfg"),
            ("XDG_DATA_HOME", "/xdg/data"),
            ("HOME", "/home/bob"),
        ]),
    )
    .expect("resolve linux xdg");
    assert_eq!(
        xdg,
        WorkspaceMode::Installed {
            config_dir: PathBuf::from("/xdg/cfg/angryscan"),
            data_dir: PathBuf::from("/xdg/data/angryscan"),
        }
    );

    let linux_home = WorkspaceMode::resolve_installed_for(
        TargetPlatform::LinuxUnix,
        env_from(&[("HOME", "/home/bob")]),
    )
    .expect("resolve linux home");
    assert_eq!(
        linux_home,
        WorkspaceMode::Installed {
            config_dir: PathBuf::from("/home/bob/.config/angryscan"),
            data_dir: PathBuf::from("/home/bob/.local/share/angryscan"),
        }
    );

    let mac = WorkspaceMode::resolve_installed_for(
        TargetPlatform::MacOs,
        env_from(&[("HOME", "/Users/bob")]),
    )
    .expect("resolve macos");
    assert_eq!(
        mac,
        WorkspaceMode::Installed {
            config_dir: PathBuf::from("/Users/bob/Library/Application Support/angryscan"),
            data_dir: PathBuf::from("/Users/bob/Library/Application Support/angryscan"),
        }
    );

    let win = WorkspaceMode::resolve_installed_for(
        TargetPlatform::Windows,
        env_from(&[
            ("APPDATA", r"C:\Users\bob\AppData\Roaming"),
            ("LOCALAPPDATA", r"C:\Users\bob\AppData\Local"),
        ]),
    )
    .expect("resolve windows");
    assert_eq!(
        win,
        WorkspaceMode::Installed {
            config_dir: PathBuf::from(r"C:\Users\bob\AppData\Roaming").join("angryscan"),
            data_dir: PathBuf::from(r"C:\Users\bob\AppData\Local").join("angryscan"),
        }
    );

    let win_fallback = WorkspaceMode::resolve_installed_for(
        TargetPlatform::Windows,
        env_from(&[("USERPROFILE", r"C:\Users\bob")]),
    )
    .expect("resolve windows fallback");
    assert_eq!(
        win_fallback,
        WorkspaceMode::Installed {
            config_dir: PathBuf::from(r"C:\Users\bob")
                .join("AppData")
                .join("Roaming")
                .join("angryscan"),
            data_dir: PathBuf::from(r"C:\Users\bob")
                .join("AppData")
                .join("Local")
                .join("angryscan"),
        }
    );

    assert_installed_init_dirs_layout();
}

fn assert_installed_init_dirs_layout() {
    let temp = TempDir::new().expect("temp dir");
    let paths = WorkspacePaths::installed(temp.path().join("cfg"), temp.path().join("dat"));
    paths.init_dirs().expect("init installed dirs");
    assert!(paths.keys_dir().is_dir());
    assert!(paths.packs_dir().is_dir());
    assert!(paths.profiles_dir().is_dir());
    assert!(paths.jobs_dir().is_dir());
    assert!(paths.connections_dir().is_dir());
    assert!(paths.secrets_dir().is_dir());
    assert!(paths.scans_dir().is_dir());
    assert_eq!(paths.config_file(), temp.path().join("cfg/config.toml"));
    assert_eq!(paths.trust_file(), temp.path().join("cfg/packs/trust.toml"));
    assert_eq!(paths.connections_dir(), temp.path().join("cfg/connections"));
    assert_eq!(paths.secrets_dir(), temp.path().join("dat/secrets"));
    assert_eq!(
        paths.secret_vault_file(),
        temp.path().join("dat/secrets/vault.enc")
    );
    assert_eq!(
        paths.secret_vault_lock_file(),
        temp.path().join("dat/secrets/.vault.lock")
    );
    assert_eq!(
        paths.scan_index_file(),
        temp.path().join("dat/scans/index.json")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(paths.secrets_dir())
            .expect("secrets dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "secrets_dir must have 0o700 permissions");
    }
}

#[test]
fn cleanup_orphaned_temp_and_completed_runs_preserves_active_scans() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    // Save real config & trust & index so we verify they are preserved
    let cfg = WorkspaceConfig::default();
    store.save_config(&cfg).expect("save config");
    store
        .save_trust(&TrustConfig::default())
        .expect("save trust");

    // Orphaned .tmp* files across config/packs/profiles/jobs/scans
    let orphan_cfg_tmp = store.paths().config_dir().join(".tmpabc123");
    let orphan_pack_tmp = store.paths().packs_dir().join(".tmp999");
    let orphan_prof_tmp = store.paths().profiles_dir().join(".tmpxyz");
    let orphan_job_tmp = store.paths().jobs_dir().join(".tmpjob");
    let orphan_scan_tmp = store.paths().scans_dir().join(".tmpidx");
    for p in [
        &orphan_cfg_tmp,
        &orphan_pack_tmp,
        &orphan_prof_tmp,
        &orphan_job_tmp,
        &orphan_scan_tmp,
    ] {
        fs::write(p, b"orphan").expect("write orphan tmp");
    }

    // Completed scan with orphaned runs/ files and .tmp* in scan dir
    let completed = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5CMP",
        10,
        ScanLifecycleState::Completed,
    );
    let completed_dir = store.paths().scans_dir().join(&completed.scan_ulid);
    write_scan_meta_json(&completed_dir, &completed, false);
    let completed_runs = completed_dir.join("runs");
    fs::create_dir_all(&completed_runs).expect("mkdir completed runs");
    let completed_run_file = completed_runs.join("p00_e0_w0_0.run");
    let completed_merge_file = completed_runs.join(".merge_p00_r0_c0.run");
    let completed_scan_tmp = completed_dir.join(".tmpmeta");
    fs::write(&completed_run_file, b"spill").expect("write completed run");
    fs::write(&completed_merge_file, b"merge").expect("write completed merge");
    fs::write(&completed_scan_tmp, b"tmp").expect("write completed scan tmp");

    // Paused scan with runs/ files -> MUST NOT BE DELETED (needed for --resume!)
    let paused = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5PAU",
        20,
        ScanLifecycleState::Paused { epoch: 1 },
    );
    let paused_dir = store.paths().scans_dir().join(&paused.scan_ulid);
    write_scan_meta_json(&paused_dir, &paused, false);
    let paused_runs = paused_dir.join("runs");
    fs::create_dir_all(&paused_runs).expect("mkdir paused runs");
    let paused_run_file = paused_runs.join("p00_e1_w0_0.run");
    fs::write(&paused_run_file, b"resume-spill").expect("write paused run");

    // Running scan with runs/ files -> MUST NOT BE DELETED!
    let running = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5RUN",
        30,
        ScanLifecycleState::Running,
    );
    let running_dir = store.paths().scans_dir().join(&running.scan_ulid);
    write_scan_meta_json(&running_dir, &running, false);
    let running_runs = running_dir.join("runs");
    fs::create_dir_all(&running_runs).expect("mkdir running runs");
    let running_run_file = running_runs.join("p01_e0_w0_0.run");
    fs::write(&running_run_file, b"live-spill").expect("write running run");

    store.register_scan(completed).expect("register completed");

    let report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup orphaned files");
    assert_eq!(report.removed_temp_files, 6);
    assert_eq!(report.removed_run_files, 2);

    // Temp files removed
    assert!(!orphan_cfg_tmp.exists());
    assert!(!orphan_pack_tmp.exists());
    assert!(!orphan_prof_tmp.exists());
    assert!(!orphan_job_tmp.exists());
    assert!(!orphan_scan_tmp.exists());
    assert!(!completed_scan_tmp.exists());

    // Completed runs removed, real files intact
    assert!(!completed_run_file.exists());
    assert!(!completed_merge_file.exists());
    assert!(store.paths().config_file().is_file());
    assert!(store.paths().trust_file().is_file());
    assert!(store.paths().scan_index_file().is_file());

    // Paused & Running runs untouched!
    assert!(paused_run_file.is_file());
    assert!(running_run_file.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let lock_mode = fs::metadata(store.paths().secret_vault_lock_file())
            .expect("vault lock metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            lock_mode, 0o600,
            "secrets/.vault.lock created by cleanup_orphaned_temp_files must have 0o600 permissions"
        );
    }
}

#[test]
fn workspace_config_defaults_and_key_provider_conversions() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let cfg = store.load_or_default_config().expect("default config");
    assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
    assert_eq!(
        MemoryProfile::from(cfg.memory_profile),
        MemoryProfile::Balanced
    );
    assert_eq!(cfg.locale, "auto");
    assert_eq!(cfg.default_scan_profile, "default");

    fs::write(
        store.paths().config_file(),
        r#"
schema_version = 1
memory_profile = "high_throughput"
locale = "ru-RU"
default_scan_profile = "strict"

[key_provider]
mode = "auto"
allow_disk_key_fallback = false
"#,
    )
    .expect("write config");

    let loaded = store
        .load_or_default_config()
        .expect("load high_throughput");
    assert_eq!(
        MemoryProfile::from(loaded.memory_profile),
        MemoryProfile::MaxServer
    );
    assert_eq!(loaded.locale, "ru-RU");

    let kp = loaded
        .key_provider
        .to_key_provider_config(store.paths(), None)
        .expect("build KeyProviderConfig");
    match kp {
        KeyProviderConfig::Auto {
            allow_disk_key_fallback,
            disk_key_path,
            workspace_id,
        } => {
            assert!(!allow_disk_key_fallback);
            assert_eq!(disk_key_path, store.paths().keys_dir().join("master.key"));
            assert_ne!(workspace_id, "");
        }
        other => panic!("expected Auto, got {other:?}"),
    }

    let pp_setting = KeyProviderSetting::Passphrase { meta_path: None };
    assert!(matches!(
        pp_setting.to_key_provider_config(store.paths(), None),
        Err(ConfigError::MissingPassphrase)
    ));
    let pp_cfg = pp_setting
        .to_key_provider_config(store.paths(), Some("correct horse battery staple"))
        .expect("passphrase config");
    assert!(matches!(
        pp_cfg,
        KeyProviderConfig::ExplicitPassphrase { .. }
    ));

    let kf_cfg = KeyProviderSetting::KeyFile {
        path: PathBuf::from("/secure/master.key"),
    }
    .to_key_provider_config(store.paths(), None)
    .expect("keyfile config");
    assert!(matches!(kf_cfg, KeyProviderConfig::ExplicitKeyFile { .. }));
}

#[test]
fn trust_config_validation_and_setting_conversions() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let trust = store.load_or_default_trust().expect("default trust");
    assert_eq!(trust.schema_version, CONFIG_SCHEMA_VERSION);
    assert!(trust.use_builtin_keys);
    assert_eq!(trust.trusted_pubkeys, Vec::<String>::new());

    assert_eq!(
        MemoryProfile::from(MemoryProfileSetting::Quiet),
        MemoryProfile::Quiet
    );
    assert_eq!(
        MemoryProfile::from(MemoryProfileSetting::Balanced),
        MemoryProfile::Balanced
    );
    assert_eq!(
        MemoryProfile::from(MemoryProfileSetting::MaxServer),
        MemoryProfile::MaxServer
    );

    assert_eq!(
        ReadPlanSetting::Full.to_read_plan(1, 4, 4096),
        ReadPlan::Full
    );
    assert_eq!(
        ReadPlanSetting::FastScan.to_read_plan(7, 8, 65_536),
        ReadPlan::FastScan {
            seed: 7,
            num_windows: 8,
            window_size: 65_536,
        }
    );

    let bad_cfg = WorkspaceConfig {
        locale: String::from("bad locale!"),
        ..Default::default()
    };
    assert!(matches!(
        store.validate_config(&bad_cfg),
        Err(ConfigError::InvalidConfig { .. })
    ));

    let bad_trust = TrustConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        use_builtin_keys: false,
        trusted_pubkeys: vec![String::from("not-hex")],
    };
    assert!(matches!(
        store.save_trust(&bad_trust),
        Err(ConfigError::InvalidConfig { .. })
    ));
    let valid_trust_store = TrustConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        use_builtin_keys: false,
        trusted_pubkeys: vec![],
    }
    .to_trust_store()
    .expect("empty trust store");
    assert!(valid_trust_store.is_empty());
}

#[test]
fn scan_index_upsert_remove_and_register_after_corruption() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let e1 = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5UP1",
        100,
        ScanLifecycleState::Running,
    );
    write_scan_meta_json(&store.paths().scans_dir().join(&e1.scan_ulid), &e1, false);
    store.register_scan(e1.clone()).expect("register e1");

    // Upsert updates existing entry rather than duplicating
    let mut e1_done = e1.clone();
    e1_done.status = ScanLifecycleState::Completed;
    e1_done.finished_at_ns = Some(500);
    store.upsert_scan(e1_done).expect("upsert e1");
    let fetched = store
        .get_scan(&e1.scan_ulid)
        .expect("get e1")
        .expect("e1 exists");
    assert_eq!(fetched.status, ScanLifecycleState::Completed);
    assert_eq!(store.list_scans().expect("list").len(), 1);

    // Corrupt index.json, then register e2 -> e1 must be preserved via auto-rebuild!
    fs::write(store.paths().scan_index_file(), b"broken").expect("corrupt index");
    let e2 = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5UP2",
        200,
        ScanLifecycleState::Completed,
    );
    store
        .register_scan(e2.clone())
        .expect("register e2 after corruption");
    let scans = store.list_scans().expect("list after register");
    assert_eq!(scans.len(), 2);

    // Remove e2
    assert!(store.remove_scan(&e2.scan_ulid).expect("remove e2"));
    assert!(!store.remove_scan(&e2.scan_ulid).expect("remove e2 again"));
    let remaining = store.list_scans().expect("list remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].scan_ulid, e1.scan_ulid);

    // Explicit rebuild_scan_index
    let rebuilt = store.rebuild_scan_index().expect("explicit rebuild");
    assert_eq!(rebuilt.entries.len(), 1);

    // MissingHomeDir error when env vars absent
    assert!(matches!(
        WorkspaceMode::resolve_installed_for(TargetPlatform::LinuxUnix, env_from(&[])),
        Err(ConfigError::MissingHomeDir { .. })
    ));
    assert_eq!(
        expand_tilde_with("~", env_from(&[("HOME", "/home/alice")])),
        PathBuf::from("/home/alice")
    );
    assert_eq!(SCAN_META_SCHEMA_VERSION, 1);
}

#[test]
fn workspace_id_is_stable_before_and_after_init_dirs() {
    let temp = TempDir::new().expect("temp dir");
    let nested = temp.path().join("nested").join("ws");
    let paths = WorkspacePaths::portable(&nested);
    let before = paths.workspace_id();
    paths.init_dirs().expect("init dirs");
    let after = paths.workspace_id();
    assert_eq!(before, after);

    // Relative non-existent path resolves identically to absolute path under current_dir
    let rel_id = WorkspacePaths::portable("nonexistent_ads_rel_ws").workspace_id();
    let abs_id = WorkspacePaths::portable(
        std::env::current_dir()
            .expect("cwd")
            .join("nonexistent_ads_rel_ws"),
    )
    .workspace_id();
    assert_eq!(rel_id, abs_id);
}

#[test]
fn validate_config_rejects_empty_key_provider_overrides() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());

    let empty_disk_path = WorkspaceConfig {
        key_provider: KeyProviderSetting::Auto {
            allow_disk_key_fallback: true,
            disk_key_path: Some(PathBuf::new()),
            workspace_id: None,
        },
        ..Default::default()
    };
    assert!(matches!(
        store.validate_config(&empty_disk_path),
        Err(ConfigError::InvalidConfig { .. })
    ));

    let empty_ws_id = WorkspaceConfig {
        key_provider: KeyProviderSetting::Auto {
            allow_disk_key_fallback: true,
            disk_key_path: None,
            workspace_id: Some(String::from("   ")),
        },
        ..Default::default()
    };
    assert!(matches!(
        store.validate_config(&empty_ws_id),
        Err(ConfigError::InvalidConfig { .. })
    ));

    let empty_meta_path = WorkspaceConfig {
        key_provider: KeyProviderSetting::Passphrase {
            meta_path: Some(PathBuf::new()),
        },
        ..Default::default()
    };
    assert!(matches!(
        store.validate_config(&empty_meta_path),
        Err(ConfigError::InvalidConfig { .. })
    ));
}

#[cfg(unix)]
#[test]
fn cleanup_orphaned_temp_files_does_not_follow_symlinks() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("temp dir");
    let outside = TempDir::new().expect("outside dir");
    let outside_file = outside.path().join("keep.run");
    fs::write(&outside_file, b"must-not-delete").expect("write outside file");

    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let completed = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5SYM",
        10,
        ScanLifecycleState::Completed,
    );
    let scan_dir = store.paths().scans_dir().join(&completed.scan_ulid);
    write_scan_meta_json(&scan_dir, &completed, false);
    symlink(outside.path(), scan_dir.join("runs")).expect("symlink runs");

    // Also place a symlinked .tmp file in config_dir
    let outside_tmp = outside.path().join("secret.txt");
    fs::write(&outside_tmp, b"keep").expect("write outside secret");
    symlink(&outside_tmp, store.paths().config_dir().join(".tmp_link")).expect("symlink .tmp_link");

    let report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup does not follow symlinks");
    assert_eq!(report.removed_temp_files, 0);
    assert_eq!(report.removed_run_files, 0);
    assert!(outside_file.is_file());
    assert!(outside_tmp.is_file());
}

#[test]
fn scan_index_rebuilds_when_entry_contains_unsafe_scan_ulid() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let valid = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5F1V",
        100,
        ScanLifecycleState::Completed,
    );
    write_scan_meta_json(
        &store.paths().scans_dir().join(&valid.scan_ulid),
        &valid,
        true,
    );

    // Inject a syntactically valid index.json with schema_version = 1 but an unsafe scan_ulid.
    let poisoned = serde_json::json!({
        "schema_version": 1,
        "entries": [
            {
                "scan_ulid": "../escape",
                "started_at_ns": 999,
                "finished_at_ns": 1000,
                "status": "Completed",
                "epoch": 0,
                "scan_profile": "default",
                "read_plan": "Full",
                "untrusted_packs_allowed": false,
                "untrusted_pack_ids": [],
                "include_raw_values": false,
                "targets": []
            }
        ]
    });
    fs::write(
        store.paths().scan_index_file(),
        serde_json::to_vec_pretty(&poisoned).expect("serialize poisoned"),
    )
    .expect("write poisoned index");

    let scans = store
        .list_scans()
        .expect("list_scans should rebuild over unsafe scan_ulid");
    assert_eq!(scans.len(), 1);
    assert_eq!(scans[0].scan_ulid, valid.scan_ulid);
}

#[test]
fn rebuild_scan_index_ignores_renamed_or_backup_scan_directories() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let ulid = "01ARZ3NDEKTSV4RRFFQ69G5F2V";
    let actual = sample_entry(ulid, 200, ScanLifecycleState::Completed);
    write_scan_meta_json(&store.paths().scans_dir().join(ulid), &actual, true);

    // A backup/renamed directory containing an older meta.json with the same scan_ulid
    // must NOT overwrite the canonical scans/<scan_ulid>/meta.json entry.
    let stale_backup = sample_entry(ulid, 50, ScanLifecycleState::Running);
    write_scan_meta_json(
        &store.paths().scans_dir().join("zzz_backup_copy"),
        &stale_backup,
        true,
    );
    // Also a renamed directory with a distinct scan_ulid whose dir name doesn't match.
    let orphan = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5ORP",
        300,
        ScanLifecycleState::Completed,
    );
    write_scan_meta_json(
        &store.paths().scans_dir().join("renamed_scan_dir"),
        &orphan,
        true,
    );

    let rebuilt = store.rebuild_scan_index().expect("rebuild scan index");
    assert_eq!(rebuilt.entries.len(), 1);
    assert_eq!(rebuilt.entries[0].scan_ulid, ulid);
    assert_eq!(rebuilt.entries[0].status, ScanLifecycleState::Completed);
    assert_eq!(rebuilt.entries[0].started_at_ns, 200);
}

#[test]
fn scan_spec_round_trip_all_source_variants_and_persistence() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    assert_eq!(SCAN_SPEC_SCHEMA_VERSION, 1);
    assert_eq!(SCAN_SPEC_FILE_NAME, "scan_spec.json");

    let sources = [
        ScanSpecSource::Fs {
            roots: vec![PathBuf::from("/data/a"), PathBuf::from("/data/b")],
            include_globs: vec![String::from("*.txt"), String::from("**/*.csv")],
            exclude_globs: vec![String::from("ignored/**")],
            min_file_size_bytes: Some(128),
            max_file_size_bytes: Some(1_048_576),
            follow_symlinks: true,
            one_file_system: true,
        },
        ScanSpecSource::Stdin,
        ScanSpecSource::Custom {
            targets: vec![String::from("custom://stream-1")],
        },
        ScanSpecSource::Connector {
            plugin_id: String::from("ads.connector.s3"),
            connection_id: String::from("prod-bucket"),
            config_redacted: serde_json::json!({
                "bucket": "corp-pii",
                "secret_key": "[REDACTED]"
            }),
            scope_override: None,
            exclude_globs: Vec::new(),
        },
    ];

    for (idx, source) in sources.into_iter().enumerate() {
        let ulid = format!("01ARZ3NDEKTSV4RRFFQ69G5SP{idx}");
        let spec = ScanSpec {
            schema_version: SCAN_SPEC_SCHEMA_VERSION,
            source,
            profile_snapshot: ScanProfileConfig {
                id: String::from("strict"),
                store_context_radius: Some(48),
                stall_timeout_secs: Some(15),
                ..ScanProfileConfig::default()
            },
            packs_snapshot: vec![ScanPackSnapshot {
                id: String::from("pack.ru.pii"),
                version: String::from("1.2.3"),
                digest_sha256: "ab".repeat(32),
                trusted: true,
            }],
            untrusted_packs_allowed: false,
            read_plan: ReadPlan::FastScan {
                seed: 7,
                num_windows: 8,
                window_size: 4096,
            },
            include_raw_values: true,
            store_context_radius: Some(64),
            object_stall_timeout_secs: Some(30),
            distinct_spill_threshold_bytes: 2 * 1024 * 1024,
            job_id: Some(String::from("nightly-job")),
            trigger: ScanTrigger::Scheduled {
                schedule_id: String::from("daily-0300"),
            },
            disabled_packs: Vec::new(),
            ocr_enabled: None,
            load_profile: None,
        };

        let expected_path = store.paths().scan_spec_file(&ulid).expect("scan_spec_file");
        assert_eq!(
            expected_path,
            store
                .paths()
                .scans_dir()
                .join(&ulid)
                .join(SCAN_SPEC_FILE_NAME)
        );
        assert!(
            store
                .try_load_scan_spec(&ulid)
                .expect("try_load missing")
                .is_none()
        );

        store.save_scan_spec(&ulid, &spec).expect("save_scan_spec");
        assert!(expected_path.is_file());

        let loaded = store.load_scan_spec(&ulid).expect("load_scan_spec");
        assert_eq!(loaded, spec);
        let try_loaded = store
            .try_load_scan_spec(&ulid)
            .expect("try_load_scan_spec")
            .expect("present");
        assert_eq!(try_loaded, spec);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn scan_spec_rejects_unsupported_schema_version_and_path_traversal() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    for bad_ulid in ["", "../escape", "a/b", "a\\b", ".hidden", "scan.toml"] {
        assert!(matches!(
            store.paths().scan_spec_file(bad_ulid),
            Err(ConfigError::InvalidId { .. })
        ));
        assert!(matches!(
            store.load_scan_spec(bad_ulid),
            Err(ConfigError::InvalidId { .. })
        ));
        assert!(matches!(
            store.try_load_scan_spec(bad_ulid),
            Err(ConfigError::InvalidId { .. })
        ));
        let dummy = ScanSpec {
            schema_version: SCAN_SPEC_SCHEMA_VERSION,
            source: ScanSpecSource::Stdin,
            profile_snapshot: ScanProfileConfig::default(),
            packs_snapshot: Vec::new(),
            untrusted_packs_allowed: false,
            read_plan: ReadPlan::Full,
            include_raw_values: false,
            store_context_radius: None,
            object_stall_timeout_secs: None,
            distinct_spill_threshold_bytes: 1_048_576,
            job_id: None,
            trigger: ScanTrigger::Manual,
            disabled_packs: Vec::new(),
            ocr_enabled: None,
            load_profile: None,
        };
        assert!(matches!(
            store.save_scan_spec(bad_ulid, &dummy),
            Err(ConfigError::InvalidId { .. })
        ));
    }

    let ulid = "01ARZ3NDEKTSV4RRFFQ69G5VER";
    let spec_path = store.paths().scan_spec_file(ulid).expect("spec path");
    fs::create_dir_all(spec_path.parent().expect("parent")).expect("mkdir scan");
    let bad_spec = ScanSpec {
        schema_version: 99,
        source: ScanSpecSource::Stdin,
        profile_snapshot: ScanProfileConfig::default(),
        packs_snapshot: Vec::new(),
        untrusted_packs_allowed: false,
        read_plan: ReadPlan::Full,
        include_raw_values: false,
        store_context_radius: None,
        object_stall_timeout_secs: None,
        distinct_spill_threshold_bytes: 1_048_576,
        job_id: None,
        trigger: ScanTrigger::Manual,
        disabled_packs: Vec::new(),
        ocr_enabled: None,
        load_profile: None,
    };
    fs::write(
        &spec_path,
        serde_json::to_vec_pretty(&bad_spec).expect("serialize bad spec"),
    )
    .expect("write bad spec");

    assert!(matches!(
        store.load_scan_spec(ulid),
        Err(ConfigError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99,
            ..
        })
    ));
    assert!(matches!(
        store.try_load_scan_spec(ulid),
        Err(ConfigError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99,
            ..
        })
    ));
    assert!(matches!(
        store.save_scan_spec(ulid, &bad_spec),
        Err(ConfigError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99,
            ..
        })
    ));

    // Future schema_version with breaking/missing v1 fields must return UnsupportedSchemaVersion, not JsonParse.
    let future_ulid = "01ARZ3NDEKTSV4RRFFQ69G5V2B";
    let future_path = store
        .paths()
        .scan_spec_file(future_ulid)
        .expect("future path");
    fs::create_dir_all(future_path.parent().expect("parent")).expect("mkdir future");
    fs::write(
        &future_path,
        br#"{"schema_version": 2, "breaking_future_field": true}"#,
    )
    .expect("write future spec");
    assert!(matches!(
        store.load_scan_spec(future_ulid),
        Err(ConfigError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 2,
            ..
        })
    ));
}

#[test]
fn cleanup_orphaned_temp_files_cleans_connections_and_secrets_while_preserving_vault() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let mut conn = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("s3_prod"),
        name: None,
        plugin_id: String::from("org.angryscan.s3"),
        description: Some(String::from("S3 bucket")),
        config: BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    conn.config.insert(
        String::from("bucket"),
        toml::Value::String(String::from("prod-data")),
    );
    conn.secrets.insert(
        String::from("secret_key"),
        SecretRef::Vault {
            key: String::from("s3_secret"),
        },
    );
    store.save_connection(&conn).expect("save connection");

    let conn_file = store.paths().connections_dir().join("s3_prod.toml");
    let conn_tmp = store.paths().connections_dir().join(".tmpconn");
    fs::write(&conn_tmp, b"orphan-conn").expect("write conn tmp");

    let vault_file = store.paths().secret_vault_file();
    let lock_file = store.paths().secret_vault_lock_file();
    let vault_tmp = store.paths().secrets_dir().join(".tmp_vault_abc");
    let vault_dot_tmp = store.paths().secrets_dir().join("vault.tmp");
    fs::write(&vault_file, b"encrypted-vault").expect("write vault.enc");
    fs::write(&lock_file, b"").expect("write .vault.lock");
    fs::write(&vault_tmp, b"orphan-vault").expect("write .tmp_vault_abc");
    fs::write(&vault_dot_tmp, b"orphan-vault-2").expect("write vault.tmp");

    let report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup orphaned files");
    assert_eq!(report.removed_temp_files, 3);

    assert!(!conn_tmp.exists());
    assert!(!vault_tmp.exists());
    assert!(!vault_dot_tmp.exists());
    assert!(conn_file.is_file());
    assert!(vault_file.is_file());
    assert!(lock_file.is_file());
    assert_eq!(
        fs::read(&vault_file).expect("read vault"),
        b"encrypted-vault"
    );
}

#[test]
fn connection_crud_roundtrip_list_and_delete() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let mut conn_b = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("zeta-pg"),
        name: None,
        plugin_id: String::from("org.angryscan.postgres"),
        description: Some(String::from("Zeta Postgres")),
        config: BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    conn_b.config.insert(
        String::from("url"),
        toml::Value::String(String::from("postgres://db.internal:5432/app")),
    );
    conn_b.secrets.insert(
        String::from("password"),
        SecretRef::Vault {
            key: String::from("pg_prod"),
        },
    );

    let mut conn_a = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("alpha-http"),
        name: None,
        plugin_id: String::from("org.angryscan.http"),
        description: None,
        config: BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    conn_a.secrets.insert(
        String::from("auth.token"),
        SecretRef::Env {
            var: String::from("API_TOKEN"),
        },
    );

    store.save_connection(&conn_b).expect("save zeta-pg");
    store.save_connection(&conn_a).expect("save alpha-http");

    // Hidden dotfiles in connections/ must be ignored by list_connections.
    fs::write(store.paths().connections_dir().join(".hidden.toml"), b"bad")
        .expect("write hidden file");

    assert_eq!(
        store.load_connection("zeta-pg").expect("load by id"),
        conn_b
    );
    assert_eq!(
        store.list_connections().expect("list connections"),
        vec![conn_a.clone(), conn_b.clone()]
    );

    // Load from explicit external path outside workspace.
    let ext_dir = TempDir::new().expect("ext dir");
    let ext_path = ext_dir.path().join("external-conn.toml");
    let ext_toml = r#"
schema_version = 1
id = "external"
plugin_id = "org.angryscan.s3"

[config]
region = "eu-central-1"

[secrets]
access_key = "prompt"
"#;
    fs::write(&ext_path, ext_toml).expect("write external conn");
    let loaded_ext = store
        .load_connection(ext_path.to_str().expect("utf8 path"))
        .expect("load external conn");
    assert_eq!(loaded_ext.id, "external");
    assert_eq!(loaded_ext.plugin_id, "org.angryscan.s3");
    assert_eq!(
        loaded_ext.secrets.get("access_key"),
        Some(&SecretRef::Prompt)
    );

    assert!(store.delete_connection("zeta-pg").expect("delete existing"));
    assert!(
        !store
            .delete_connection("zeta-pg")
            .expect("delete missing returns false")
    );
    assert_eq!(
        store.list_connections().expect("list after delete"),
        vec![conn_a]
    );
}

#[test]
fn connection_crud_rejects_plaintext_secrets_and_invalid_ids() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    // Manually edited connections/raw.toml with plaintext password -> PlaintextSecretRejected
    let raw_path = store.paths().connections_dir().join("raw.toml");
    fs::write(
        &raw_path,
        r#"
schema_version = 1
id = "raw"
plugin_id = "org.angryscan.postgres"

[config]
url = "postgres://db:5432/app"

[secrets]
password = "raw-pass"
"#,
    )
    .expect("write raw.toml");

    let err = store
        .load_connection("raw")
        .expect_err("must reject raw password");
    assert!(
        matches!(err, ConfigError::PlaintextSecretRejected { .. }),
        "expected PlaintextSecretRejected, got {err:?}"
    );
    assert!(
        !err.to_string().contains("raw-pass"),
        "error must not leak raw secret: {err}"
    );

    // Invalid IDs on save_connection, delete_connection, and non-path load_connection -> InvalidId
    let bad_conn = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("../evil"),
        plugin_id: String::from("org.angryscan.postgres"),
        ..Default::default()
    };
    assert!(matches!(
        store.save_connection(&bad_conn),
        Err(ConfigError::InvalidId { .. })
    ));
    assert!(matches!(
        store.delete_connection("../escape"),
        Err(ConfigError::InvalidId { .. })
    ));
    assert!(matches!(
        store.load_connection("foo..bar"),
        Err(ConfigError::InvalidId { .. })
    ));
    assert!(matches!(
        store.load_connection("a:b"),
        Err(ConfigError::InvalidId { .. })
    ));

    let mut dsn_conn = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("dsn-secret"),
        plugin_id: String::from("org.angryscan.postgres"),
        ..Default::default()
    };
    dsn_conn.config.insert(
        String::from("dsn"),
        toml::Value::String(String::from("postgres://alice:s3cr3t@db:5432/app")),
    );
    let dsn_err = store
        .save_connection(&dsn_conn)
        .expect_err("must reject embedded DSN password in config.dsn");
    assert!(
        matches!(dsn_err, ConfigError::PlaintextSecretRejected { .. }),
        "expected PlaintextSecretRejected, got {dsn_err:?}"
    );
    assert!(
        !dsn_err.to_string().contains("s3cr3t"),
        "error must not leak DSN password: {dsn_err}"
    );
    assert!(
        !store
            .paths()
            .connections_dir()
            .join("dsn-secret.toml")
            .exists(),
        "rejected connection must not be persisted"
    );
}

#[test]
fn scan_index_sanitizes_targets_and_preserves_file_uris() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let raw_pg = "postgres://alice:p@ss@db/app?token=t1";
    let raw_https = "https://ghp_tok@git.example/r?access_token=abc#id_token=xyz";
    let file_uri = "file:///tmp/a?b#c@d.txt";

    let mut e1 = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5SA1",
        100,
        ScanLifecycleState::Completed,
    );
    e1.targets = vec![
        String::from(raw_pg),
        String::from(raw_https),
        String::from(file_uri),
    ];

    store.upsert_scan(e1.clone()).expect("upsert scan");
    let raw_index = fs::read_to_string(store.paths().scan_index_file()).expect("read index.json");
    for secret in ["p@ss", "alice", "t1", "ghp_tok", "abc", "xyz"] {
        assert!(
            !raw_index.contains(secret),
            "scans/index.json leaked secret '{secret}': {raw_index}"
        );
    }

    let expected_targets = vec![
        String::from("postgres://db/app?token=[REDACTED]"),
        String::from("https://git.example/r?access_token=[REDACTED]#id_token=[REDACTED]"),
        String::from(file_uri),
    ];
    let fetched = store
        .get_scan(&e1.scan_ulid)
        .expect("get_scan")
        .expect("entry present");
    assert_eq!(fetched.targets, expected_targets);

    // Also test rebuild_scan_index from a meta.json containing unsanitized targets
    let mut e2 = sample_entry(
        "01ARZ3NDEKTSV4RRFFQ69G5SA2",
        200,
        ScanLifecycleState::Completed,
    );
    e2.targets = vec![
        String::from(raw_pg),
        String::from(raw_https),
        String::from(file_uri),
    ];
    write_scan_meta_json(&store.paths().scans_dir().join(&e2.scan_ulid), &e2, false);
    fs::write(
        store
            .paths()
            .scans_dir()
            .join(&e1.scan_ulid)
            .join("meta.json"),
        fs::read(
            store
                .paths()
                .scans_dir()
                .join(&e2.scan_ulid)
                .join("meta.json"),
        )
        .expect("copy template"),
    )
    .ok();
    write_scan_meta_json(&store.paths().scans_dir().join(&e1.scan_ulid), &e1, false);

    let rebuilt = store.rebuild_scan_index().expect("rebuild_scan_index");
    let raw_rebuilt_index =
        fs::read_to_string(store.paths().scan_index_file()).expect("read rebuilt index.json");
    for secret in ["p@ss", "alice", "t1", "ghp_tok", "abc", "xyz"] {
        assert!(
            !raw_rebuilt_index.contains(secret),
            "rebuilt scans/index.json leaked secret '{secret}': {raw_rebuilt_index}"
        );
    }
    assert_eq!(rebuilt.entries.len(), 2);
    for entry in &rebuilt.entries {
        assert_eq!(entry.targets, expected_targets);
    }
}

#[test]
fn scan_spec_write_atomic_sanitizes_custom_targets_and_preserves_file_uris() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let raw_pg = "postgres://alice:p@ss@db/app?token=t1";
    let file_uri = "file:///tmp/a?b#c@d.txt";
    let ulid = "01ARZ3NDEKTSV4RRFFQ69G5SPX";
    let spec_path = store.paths().scan_spec_file(ulid).expect("scan_spec_file");

    let spec = ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Custom {
            targets: vec![String::from(raw_pg), String::from(file_uri)],
        },
        profile_snapshot: ScanProfileConfig::default(),
        packs_snapshot: Vec::new(),
        untrusted_packs_allowed: false,
        read_plan: ReadPlan::Full,
        include_raw_values: false,
        store_context_radius: None,
        object_stall_timeout_secs: None,
        distinct_spill_threshold_bytes: 1_048_576,
        job_id: None,
        trigger: ScanTrigger::Manual,
        disabled_packs: Vec::new(),
        ocr_enabled: None,
        load_profile: None,
    };

    spec.write_atomic(&spec_path).expect("write_atomic");

    let raw_json = fs::read_to_string(&spec_path).expect("read scan_spec.json");
    for secret in ["alice", "p@ss", "t1"] {
        assert!(
            !raw_json.contains(secret),
            "scan_spec.json leaked secret '{secret}': {raw_json}"
        );
    }
    assert!(
        raw_json.contains("postgres://db/app?token=[REDACTED]"),
        "scan_spec.json missing redacted target: {raw_json}"
    );
    assert!(
        raw_json.contains(file_uri),
        "scan_spec.json did not preserve file URI byte-for-byte: {raw_json}"
    );

    let loaded = ScanSpec::read(&spec_path).expect("ScanSpec::read");
    assert_eq!(
        loaded.source,
        ScanSpecSource::Custom {
            targets: vec![
                String::from("postgres://db/app?token=[REDACTED]"),
                String::from(file_uri),
            ],
        }
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn scan_profile_user_regexes_validate_linear_patterns_keys_and_masks() {
    use ads_config::UserRegexConfig;

    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let valid_profile = ScanProfileConfig {
        id: String::from("with-regex"),
        user_regexes: vec![UserRegexConfig {
            key: String::from("user.emp_id"),
            pattern: String::from(r"EMP-\d{6}"),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::keep_first(4, '#'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    store
        .save_profile(&valid_profile)
        .expect("save valid profile with user_regexes");
    let loaded = store.load_profile("with-regex").expect("load profile");
    assert_eq!(loaded, valid_profile);
    let rule = loaded.user_regexes[0].to_user_regex_rule();
    assert_eq!(rule.key, "user.emp_id");
    assert_eq!(rule.boundary_mode, UserSigBoundary::WholeWord);
    assert!(rule.case_insensitive);

    // Non-linear / ReDoS patterns must fail with ConfigError::InvalidPattern
    for bad_pat in [r"(?<=id:)\d+", r".+", r"(a+)\1"] {
        let bad_profile = ScanProfileConfig {
            id: String::from("bad-regex"),
            user_regexes: vec![UserRegexConfig {
                key: String::from("user.redos"),
                pattern: String::from(bad_pat),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: true,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            }],
            ..ScanProfileConfig::default()
        };
        let err = store.save_profile(&bad_profile).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidPattern { ref key, .. } if key == "user.redos"),
            "expected ConfigError::InvalidPattern for {bad_pat:?}, got {err:?}"
        );
    }

    // Empty key / pattern rejected with InvalidConfig
    let empty_pat = ScanProfileConfig {
        id: String::from("empty-pat"),
        user_regexes: vec![UserRegexConfig {
            key: String::from("user.empty"),
            pattern: String::new(),
            severity: Severity::Low,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    assert!(matches!(
        store.save_profile(&empty_pat),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Collision between user_signatures and user_regexes rejected
    let collision = ScanProfileConfig {
        id: String::from("collision"),
        user_signatures: vec![UserSignatureConfig {
            key: String::from("user.shared"),
            literal: String::from("ABC"),
            severity: Severity::Low,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        user_regexes: vec![UserRegexConfig {
            key: String::from("user.shared"),
            pattern: String::from(r"ABC-\d{3}"),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    assert!(matches!(
        store.save_profile(&collision),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Invalid mask_default (control char) rejected
    let bad_mask = ScanProfileConfig {
        id: String::from("bad-mask"),
        user_regexes: vec![UserRegexConfig {
            key: String::from("user.bad_mask"),
            pattern: String::from(r"ID-\d{4}"),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('\0'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    assert!(matches!(
        store.save_profile(&bad_mask),
        Err(ConfigError::InvalidConfig { .. })
    ));
}

#[test]
fn mask_stage_dir_lives_under_data_dir_and_cleanup_respects_lock_and_grace_window() {
    use fs4::fs_std::FileExt;

    // 1. Installed mode puts mask_stage_dir strictly under data_dir (not config_dir)
    let installed_paths = WorkspacePaths::installed("/tmp/ads-cfg-only", "/tmp/ads-data-only");
    assert_eq!(
        installed_paths.mask_stage_dir(),
        PathBuf::from("/tmp/ads-data-only")
            .join("tmp")
            .join("mask-stage")
    );
    assert!(
        !installed_paths
            .mask_stage_dir()
            .starts_with("/tmp/ads-cfg-only")
    );

    // 2. Portable mode + cleanup_orphaned_temp_files behavior
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let stage_dir = store.paths().mask_stage_dir();
    assert_eq!(stage_dir, temp.path().join("tmp").join("mask-stage"));

    // NotFound when mask-stage has not been created yet is ignored
    let initial = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup with missing mask-stage");
    assert_eq!(initial.removed_temp_files, 0);

    fs::create_dir_all(&stage_dir).expect("create mask-stage");

    // (a) Active run-* with exclusive .run.lock held must NOT be removed
    let active_run = stage_dir.join("run-active-1");
    fs::create_dir_all(&active_run).expect("create active run dir");
    let active_lock_path = active_run.join(".run.lock");
    let active_lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&active_lock_path)
        .expect("open active lock");
    assert!(
        FileExt::try_lock_exclusive(&active_lock_file).expect("lock active"),
        "expected exclusive lock on active run"
    );
    fs::write(active_run.join("staged.csv"), b"active").expect("write active file");

    // (b) Fresh run-* without .run.lock (< 60s mtime) must NOT be removed (creation race guard)
    let fresh_run = stage_dir.join("run-fresh-no-lock");
    fs::create_dir_all(&fresh_run).expect("create fresh run dir");
    fs::write(fresh_run.join("staged.csv"), b"fresh").expect("write fresh file");

    // (c) Orphaned run-* with unlocked .run.lock MUST be removed
    let orphan_run = stage_dir.join("run-orphan-1");
    fs::create_dir_all(&orphan_run).expect("create orphan run dir");
    fs::write(orphan_run.join(".run.lock"), b"").expect("write orphan lock");
    fs::write(orphan_run.join("staged.csv"), b"orphan").expect("write orphan file");

    // (d) Non-run-* directory inside mask-stage must NOT be touched
    let unrelated_dir = stage_dir.join("keep-me");
    fs::create_dir_all(&unrelated_dir).expect("create unrelated dir");

    let report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup mask-stage");
    assert_eq!(report.removed_temp_files, 1);

    assert!(active_run.is_dir(), "locked active run-* must survive");
    assert!(
        fresh_run.is_dir(),
        "fresh unlocked run-* without .run.lock must survive"
    );
    assert!(
        !orphan_run.exists(),
        "orphaned unlocked run-* must be removed"
    );
    assert!(unrelated_dir.is_dir(), "non-run-* directory must survive");

    // Release active lock and re-run cleanup -> now active_run is orphaned and removed
    let _ = FileExt::unlock(&active_lock_file);
    drop(active_lock_file);

    let report2 = store
        .cleanup_orphaned_temp_files()
        .expect("second cleanup mask-stage");
    assert_eq!(report2.removed_temp_files, 1);
    assert!(
        !active_run.exists(),
        "unlocked run-* must be removed on subsequent cleanup"
    );

    // (e) Fresh reveal stage/sst files under data_dir/tmp (< 3600s grace) must be preserved
    let tmp_dir = temp.path().join("tmp");
    let reveal_stage = tmp_dir.join("ads-reveal-stage-live");
    let reveal_sst = tmp_dir.join("ads-reveal-sst-live");
    fs::write(&reveal_stage, b"in-progress").expect("write reveal stage");
    fs::write(&reveal_sst, b"sst-in-progress").expect("write reveal sst");

    let report3 = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup with fresh reveal stage files");
    assert_eq!(report3.removed_temp_files, 0);
    assert!(
        reveal_stage.is_file(),
        "fresh ads-reveal-stage-* within 3600s grace must survive"
    );
    assert!(
        reveal_sst.is_file(),
        "fresh ads-reveal-sst-* within 3600s grace must survive"
    );
}

#[test]
fn delete_profile_and_delete_job_remove_existing_ignore_missing_and_reject_invalid_ids() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let profile = ScanProfileConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("audit-profile"),
        ..Default::default()
    };
    store.save_profile(&profile).expect("save profile");
    assert_eq!(store.list_profiles().expect("list profiles").len(), 1);
    assert!(
        store
            .delete_profile("audit-profile")
            .expect("delete existing profile")
    );
    assert!(
        !store
            .delete_profile("audit-profile")
            .expect("delete absent profile returns false")
    );
    assert_eq!(
        store.list_profiles().expect("list profiles empty"),
        Vec::<ScanProfileConfig>::new()
    );
    assert!(matches!(
        store.delete_profile("../escape"),
        Err(ConfigError::InvalidId { .. })
    ));

    let job = JobConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("nightly-job"),
        targets: vec![PathBuf::from("/tmp/data")],
        ..Default::default()
    };
    store.save_job(&job).expect("save job");
    assert_eq!(store.list_jobs().expect("list jobs").len(), 1);
    assert!(
        store
            .delete_job("nightly-job")
            .expect("delete existing job")
    );
    assert!(
        !store
            .delete_job("nightly-job")
            .expect("delete absent job returns false")
    );
    assert_eq!(
        store.list_jobs().expect("list jobs empty"),
        Vec::<JobConfig>::new()
    );
    assert!(matches!(
        store.delete_job("../escape"),
        Err(ConfigError::InvalidId { .. })
    ));
}

#[test]
fn cleanup_orphaned_temp_files_respects_triage_lock_in_completed_scan() {
    use fs4::fs_std::FileExt;

    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let scan_ulid = "01JABCDEF0123456789ABCDEFG";
    let scan_dir = store.paths().scans_dir().join(scan_ulid);
    fs::create_dir_all(&scan_dir).expect("create completed scan dir");

    let meta = serde_json::json!({
        "schema_version": 1,
        "scan_ulid": scan_ulid,
        "started_at_ns": 1_700_000_000_000_000_000u64,
        "finished_at_ns": 1_700_000_001_000_000_000u64,
        "status": "Completed",
        "epoch": 0,
        "scan_profile": "default",
        "read_plan": "Full",
        "include_raw_values": false,
        "targets": ["/tmp/data"]
    });
    fs::write(
        scan_dir.join("meta.json"),
        serde_json::to_vec_pretty(&meta).expect("serialize meta"),
    )
    .expect("write meta.json");
    fs::write(scan_dir.join("scan.lock"), b"").expect("write scan.lock");

    // Acquire exclusive .triage.lock to simulate an active triage.json write
    let triage_lock_path = scan_dir.join(".triage.lock");
    let triage_lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&triage_lock_path)
        .expect("open .triage.lock");
    assert!(
        FileExt::try_lock_exclusive(&triage_lock_file).expect("lock .triage.lock"),
        "expected exclusive lock on .triage.lock"
    );

    let inflight_triage_tmp = scan_dir.join(".tmp_triage_inflight1");
    let other_orphan_tmp = scan_dir.join(".tmp_other_orphan");
    fs::write(&inflight_triage_tmp, b"inflight triage").expect("write inflight triage tmp");
    fs::write(&other_orphan_tmp, b"orphan other").expect("write other orphan tmp");

    // While .triage.lock is held, .tmp_triage_* MUST survive while unrelated .tmp* is removed
    let report_locked = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup while .triage.lock held");
    assert_eq!(report_locked.removed_temp_files, 1);
    assert!(
        inflight_triage_tmp.is_file(),
        "in-flight .tmp_triage_* must NOT be removed while .triage.lock is held"
    );
    assert!(!other_orphan_tmp.exists());
    assert!(triage_lock_path.is_file());

    // Release .triage.lock -> orphaned .tmp_triage_* MUST now be removed
    let _ = FileExt::unlock(&triage_lock_file);
    drop(triage_lock_file);

    let report_unlocked = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup after .triage.lock released");
    assert_eq!(report_unlocked.removed_temp_files, 1);
    assert!(
        !inflight_triage_tmp.exists(),
        "orphaned .tmp_triage_* must be removed when .triage.lock is free"
    );
    assert!(triage_lock_path.is_file());
}
