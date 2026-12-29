#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use ads_config::{
    CONFIG_SCHEMA_VERSION, ConfigError, ConnectionConfig, ConnectorScopeOverride,
    CustomRuleGroupConfig, JobConfig, MAX_RULE_GROUPS, MAX_RULES_PER_GROUP, MaskConfig,
    ReadPlanSetting, SCAN_SPEC_SCHEMA_VERSION, ScanIndexEntry, ScanLoadProfile, ScanProfileConfig,
    ScanSpec, ScanSpecSource, ScanTrigger, UserDictionaryConfig, UserRegexConfig,
    UserSigBoundarySetting, UserSignatureConfig, WorkspacePaths, WorkspaceStore,
};
use ads_sink::ScanLifecycleState;
use ads_types::{ReadPlan, Severity};
use tempfile::TempDir;

fn sample_signature(key: &str, enabled: bool) -> UserSignatureConfig {
    UserSignatureConfig {
        key: key.to_owned(),
        literal: format!("LIT-{key}"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled,
    }
}

fn sample_regex(key: &str, enabled: bool) -> UserRegexConfig {
    UserRegexConfig {
        key: key.to_owned(),
        pattern: String::from(r"EMP-\d{6}"),
        severity: Severity::Medium,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: true,
        mask_default: MaskConfig::keep_first(3, '*'),
        enabled,
    }
}

fn sample_dict(key: &str, enabled: bool) -> UserDictionaryConfig {
    UserDictionaryConfig {
        key: key.to_owned(),
        entries: Some(vec![String::from("ALPHA"), String::from("BETA")]),
        path: None,
        severity: Severity::Low,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: true,
        mask_default: MaskConfig::redact('#'),
        enabled,
    }
}

#[test]
fn rules_dir_layout_init_dirs_and_temp_cleanup() {
    let temp = TempDir::new().expect("temp dir");

    // Portable mode
    let portable_root = temp.path().join("portable");
    let portable_paths = WorkspacePaths::portable(&portable_root);
    assert_eq!(portable_paths.rules_dir(), portable_root.join("rules"));
    assert_eq!(
        portable_paths
            .rule_group_file("corp-secrets")
            .expect("valid id"),
        portable_root.join("rules").join("corp-secrets.toml")
    );
    assert!(matches!(
        portable_paths.rule_group_file("../escape"),
        Err(ConfigError::InvalidId { .. })
    ));
    portable_paths.init_dirs().expect("init portable dirs");
    assert!(portable_paths.rules_dir().is_dir());

    // Installed mode
    let cfg_dir = temp.path().join("installed-cfg");
    let data_dir = temp.path().join("installed-data");
    let installed_paths = WorkspacePaths::installed(&cfg_dir, &data_dir);
    assert_eq!(installed_paths.rules_dir(), cfg_dir.join("rules"));
    assert_eq!(
        installed_paths
            .rule_group_file("finance")
            .expect("valid id"),
        cfg_dir.join("rules").join("finance.toml")
    );
    installed_paths.init_dirs().expect("init installed dirs");
    assert!(installed_paths.rules_dir().is_dir());

    // cleanup_orphaned_temp_files removes .tmp* in rules_dir while keeping .toml and .rules.lock
    let store = WorkspaceStore::new(portable_paths);
    let group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("keep-me"),
        name: Some(String::from("Keep Me")),
        description: None,
        signatures: vec![sample_signature("user.keep", true)],
        regexes: Vec::new(),
        dictionaries: Vec::new(),
    };
    store.save_rule_group(&group).expect("save rule group");
    let orphan_tmp = store.paths().rules_dir().join(".tmp_rule_orphan");
    fs::write(&orphan_tmp, b"orphan").expect("write orphan tmp");

    let report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup_orphaned_temp_files");
    assert_eq!(report.removed_temp_files, 1);
    assert!(!orphan_tmp.exists());
    assert!(store.paths().rule_group_file("keep-me").unwrap().is_file());
    assert!(store.paths().rules_lock_file().is_file());
}

#[test]
fn rule_group_crud_limits_collisions_and_dictionary_validation() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    // Empty list initially
    assert_eq!(
        store.list_rule_groups().expect("list empty"),
        Vec::<String>::new()
    );

    // Save and load roundtrip with mixed rule types and enabled = false
    let group_b = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("zeta-rules"),
        name: Some(String::from("Zeta Rules")),
        description: Some(String::from("Custom detectors for Zeta")),
        signatures: vec![sample_signature("user.z.sig", false)],
        regexes: vec![sample_regex("user.z.rx", true)],
        dictionaries: vec![sample_dict("user.z.dict", false)],
    };
    let group_a = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("alpha-rules"),
        name: None,
        description: None,
        signatures: vec![sample_signature("user.a.sig", true)],
        regexes: Vec::new(),
        dictionaries: Vec::new(),
    };
    store.save_rule_group(&group_b).expect("save zeta");
    store.save_rule_group(&group_a).expect("save alpha");

    assert_eq!(
        store.list_rule_groups().expect("list sorted"),
        vec![String::from("alpha-rules"), String::from("zeta-rules")]
    );
    let loaded_b = store.load_rule_group("zeta-rules").expect("load zeta");
    assert_eq!(loaded_b, group_b);
    assert!(!loaded_b.signatures[0].enabled);
    assert!(loaded_b.regexes[0].enabled);
    assert!(!loaded_b.dictionaries[0].enabled);

    // ID mismatch between file name and content rejected on load
    let mismatch_path = store.paths().rule_group_file("wrong-name").unwrap();
    fs::write(&mismatch_path, "schema_version = 1\nid = \"other-id\"\n")
        .expect("write mismatched id");
    assert!(matches!(
        store.load_rule_group("wrong-name"),
        Err(ConfigError::InvalidConfig { .. })
    ));
    fs::remove_file(&mismatch_path).expect("cleanup mismatch");

    // Key collision within a group (even when one rule has enabled = false) rejected
    let collision_group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("collision"),
        name: None,
        description: None,
        signatures: vec![sample_signature("user.dup", false)],
        regexes: vec![sample_regex("user.dup", true)],
        dictionaries: Vec::new(),
    };
    assert!(matches!(
        store.save_rule_group(&collision_group),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Mutual exclusion of entries/path in dictionary inside rule group
    let bad_dict_group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("bad-dict"),
        name: None,
        description: None,
        signatures: Vec::new(),
        regexes: Vec::new(),
        dictionaries: vec![UserDictionaryConfig {
            key: String::from("user.both"),
            entries: Some(vec![String::from("A")]),
            path: Some(String::from("dictionaries/a.txt")),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
    };
    assert!(matches!(
        store.save_rule_group(&bad_dict_group),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // 256 rules in one group -> OK; 257 rules -> error
    let sigs_256: Vec<UserSignatureConfig> = (0..MAX_RULES_PER_GROUP)
        .map(|i| sample_signature(&format!("user.k{i}"), true))
        .collect();
    let max_rules_group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("max-256"),
        name: None,
        description: None,
        signatures: sigs_256,
        regexes: Vec::new(),
        dictionaries: Vec::new(),
    };
    store
        .save_rule_group(&max_rules_group)
        .expect("256 rules must succeed");

    let mut over_rules_group = max_rules_group;
    over_rules_group.id = String::from("over-257");
    over_rules_group
        .regexes
        .push(sample_regex("user.extra", true));
    assert!(matches!(
        store.save_rule_group(&over_rules_group),
        Err(ConfigError::InvalidConfig { .. })
    ));
}

#[test]
fn rule_group_workspace_limit_128_enforced_on_create_but_allows_update() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    // Stray unsafe-named .toml file must not count against the 128 valid-group limit
    fs::write(
        store.paths().rules_dir().join("stray..ignored.toml"),
        "schema_version = 1\nid = \"ignored\"\n",
    )
    .expect("write stray toml");

    for i in 0..MAX_RULE_GROUPS {
        let group = CustomRuleGroupConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: format!("grp-{i:03}"),
            ..CustomRuleGroupConfig::default()
        };
        store
            .save_rule_group(&group)
            .expect("save within 128 limit");
    }
    assert_eq!(
        store.list_rule_groups().expect("list 128").len(),
        MAX_RULE_GROUPS
    );

    // Updating an existing group at 128 must succeed
    let updated = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("grp-000"),
        name: Some(String::from("Updated Group 0")),
        ..CustomRuleGroupConfig::default()
    };
    store
        .save_rule_group(&updated)
        .expect("updating existing group at 128 limit must succeed");

    // Creating 129th group must fail
    let extra = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("grp-128"),
        ..CustomRuleGroupConfig::default()
    };
    assert!(matches!(
        store.save_rule_group(&extra),
        Err(ConfigError::InvalidConfig { .. })
    ));
}

#[test]
fn delete_rule_group_checks_profile_dependencies_and_supports_detach() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    for id in ["grp-shared", "grp-other"] {
        store
            .save_rule_group(&CustomRuleGroupConfig {
                schema_version: CONFIG_SCHEMA_VERSION,
                id: id.to_owned(),
                ..CustomRuleGroupConfig::default()
            })
            .expect("save group");
    }

    let p_beta = ScanProfileConfig {
        id: String::from("beta"),
        name: Some(String::from("Beta Profile")),
        enabled_rule_groups: vec![String::from("grp-shared"), String::from("grp-other")],
        ..ScanProfileConfig::default()
    };
    let p_alpha = ScanProfileConfig {
        id: String::from("alpha"),
        enabled_rule_groups: vec![String::from("grp-shared")],
        ..ScanProfileConfig::default()
    };
    let p_unrelated = ScanProfileConfig {
        id: String::from("gamma"),
        enabled_rule_groups: vec![String::from("grp-other")],
        ..ScanProfileConfig::default()
    };
    store.save_profile(&p_beta).expect("save beta");
    store.save_profile(&p_alpha).expect("save alpha");
    store.save_profile(&p_unrelated).expect("save gamma");

    // 1. delete_rule_group(id, false) with dependent profiles -> RuleGroupInUse, file preserved
    let err = store
        .delete_rule_group("grp-shared", false)
        .expect_err("must fail when profiles reference group");
    assert!(
        matches!(
            &err,
            ConfigError::RuleGroupInUse { group_id, profile_ids }
                if group_id == "grp-shared" && profile_ids == &vec![String::from("alpha"), String::from("beta")]
        ),
        "expected RuleGroupInUse with [alpha, beta], got {err:?}"
    );
    assert!(
        store
            .paths()
            .rule_group_file("grp-shared")
            .unwrap()
            .is_file(),
        "group file must not be deleted when detach = false"
    );

    // 2. delete_rule_group(id, true) -> detaches alpha & beta, deletes file, keeps grp-other intact
    let detached = store
        .delete_rule_group("grp-shared", true)
        .expect("detach and delete must succeed");
    assert_eq!(detached, vec![String::from("alpha"), String::from("beta")]);
    assert!(
        !store
            .paths()
            .rule_group_file("grp-shared")
            .unwrap()
            .exists()
    );

    let loaded_alpha = store.load_profile("alpha").expect("reload alpha");
    assert_eq!(loaded_alpha.enabled_rule_groups, Vec::<String>::new());

    let loaded_beta = store.load_profile("beta").expect("reload beta");
    assert_eq!(
        loaded_beta.enabled_rule_groups,
        vec![String::from("grp-other")]
    );

    let loaded_gamma = store.load_profile("gamma").expect("reload gamma");
    assert_eq!(
        loaded_gamma.enabled_rule_groups,
        vec![String::from("grp-other")]
    );

    // 3. Deleting a non-existent group returns NotFound
    let not_found = store
        .delete_rule_group("grp-shared", false)
        .expect_err("deleting missing group must return NotFound");
    assert!(
        matches!(not_found, ConfigError::Io { ref source, .. } if source.kind() == ErrorKind::NotFound),
        "expected NotFound, got {not_found:?}"
    );
}

#[test]
fn per_rule_enabled_backward_compat_and_profile_enabled_rule_groups_validation() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    // Legacy M3 profile TOML without `name`, `enabled_rule_groups`, or per-rule `enabled`
    let legacy_profile_toml = r#"
schema_version = 1
id = "legacy-m3"
scan_profile = "balanced"
read_plan = "full"

[[user_signatures]]
key = "user.legacy.sig"
literal = "TOKEN-"
severity = "high"

[[user_regexes]]
key = "user.legacy.rx"
pattern = "ID-[0-9]{4}"
severity = "medium"

[[user_dictionaries]]
key = "user.legacy.dict"
entries = ["FOO", "BAR"]
severity = "low"
"#;
    let profile_path = store.paths().profiles_dir().join("legacy-m3.toml");
    fs::write(&profile_path, legacy_profile_toml).expect("write legacy profile");

    let loaded = store
        .load_profile("legacy-m3")
        .expect("load legacy profile");
    assert_eq!(loaded.name, None);
    assert_eq!(loaded.enabled_rule_groups, Vec::<String>::new());
    assert!(loaded.user_signatures[0].enabled);
    assert!(loaded.user_regexes[0].enabled);
    assert!(loaded.user_dictionaries[0].enabled);

    // Explicit enabled = false round-trips
    let mut updated = loaded;
    updated.name = Some(String::from("Migrated Profile"));
    updated.enabled_rule_groups = vec![String::from("corp-rules")];
    updated.user_signatures[0].enabled = false;
    updated.user_regexes[0].enabled = false;
    updated.user_dictionaries[0].enabled = false;
    store.save_profile(&updated).expect("save updated profile");

    let reloaded = store
        .load_profile("legacy-m3")
        .expect("reload updated profile");
    assert_eq!(reloaded, updated);
    assert!(!reloaded.user_signatures[0].enabled);
    assert!(!reloaded.user_regexes[0].enabled);
    assert!(!reloaded.user_dictionaries[0].enabled);

    // Duplicate or invalid enabled_rule_groups rejected
    let dup_profile = ScanProfileConfig {
        id: String::from("dup-groups"),
        enabled_rule_groups: vec![String::from("g1"), String::from("g1")],
        ..ScanProfileConfig::default()
    };
    assert!(matches!(
        store.save_profile(&dup_profile),
        Err(ConfigError::InvalidConfig { .. })
    ));

    let bad_id_profile = ScanProfileConfig {
        id: String::from("bad-group-id"),
        enabled_rule_groups: vec![String::from("../evil")],
        ..ScanProfileConfig::default()
    };
    assert!(matches!(
        store.save_profile(&bad_id_profile),
        Err(ConfigError::InvalidId { .. })
    ));
}

#[test]
fn extended_job_connection_scan_spec_and_index_roundtrip_and_validation() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    // 1. JobConfig new fields roundtrip & validation
    let valid_job = JobConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("conn-scoped"),
        name: Some(String::from("Scoped Connector Job")),
        description: Some(String::from("Scans selected buckets")),
        targets: Vec::new(),
        connection_id: Some(String::from("s3-prod")),
        selected_roots: vec![String::from("bucket-a"), String::from("bucket-b")],
        profile: Some(String::from("default")),
        read_plan: Some(ReadPlanSetting::FastScan),
        ocr: Some(true),
        archive_max_depth: Some(64),
        disabled_packs: vec![String::from("ru.base"), String::from("org.example.extra")],
        load_profile: Some(ScanLoadProfile::Background),
        ..JobConfig::default()
    };
    store.save_job(&valid_job).expect("save valid job");
    assert_eq!(store.load_job("conn-scoped").expect("load job"), valid_job);

    // archive_max_depth boundary checks: 1 ok, 0 and 65 fail
    let mut depth_1 = valid_job.clone();
    depth_1.id = String::from("depth-1");
    depth_1.archive_max_depth = Some(1);
    store.save_job(&depth_1).expect("archive_max_depth = 1 ok");

    for bad_depth in [0, 65] {
        let mut bad_job = valid_job.clone();
        bad_job.id = format!("depth-{bad_depth}");
        bad_job.archive_max_depth = Some(bad_depth);
        assert!(matches!(
            store.save_job(&bad_job),
            Err(ConfigError::InvalidConfig { .. })
        ));
    }

    // targets + selected_roots mutually exclusive
    let both_job = JobConfig {
        id: String::from("both"),
        targets: vec![PathBuf::from("/srv/data")],
        selected_roots: vec![String::from("root-a")],
        ..JobConfig::default()
    };
    assert!(matches!(
        store.save_job(&both_job),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // selected_roots without connection_id rejected
    let orphan_roots_job = JobConfig {
        id: String::from("orphan-roots"),
        selected_roots: vec![String::from("root-a")],
        ..JobConfig::default()
    };
    assert!(matches!(
        store.save_job(&orphan_roots_job),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // 2. ConnectionConfig name roundtrip + deny_unknown_fields on RawConnectionConfig
    let conn = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("pg-main"),
        name: Some(String::from("Primary Postgres")),
        plugin_id: String::from("org.angryscan.postgres"),
        description: Some(String::from("Prod DB")),
        config: BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    store.save_connection(&conn).expect("save named connection");
    assert_eq!(
        store.load_connection("pg-main").expect("load named conn"),
        conn
    );

    // Legacy M3 connection TOML without `name` still parses cleanly
    fs::write(
        store.paths().connections_dir().join("legacy-conn.toml"),
        "schema_version = 1\nid = \"legacy-conn\"\nplugin_id = \"org.angryscan.s3\"\n",
    )
    .expect("write legacy conn");
    let loaded_legacy_conn = store
        .load_connection("legacy-conn")
        .expect("load legacy conn");
    assert_eq!(loaded_legacy_conn.name, None);

    // RawConnectionConfig rejects unknown fields
    fs::write(
        store.paths().connections_dir().join("unknown-field.toml"),
        "schema_version = 1\nid = \"unknown-field\"\nplugin_id = \"org.angryscan.s3\"\nextra = true\n",
    )
    .expect("write unknown-field conn");
    assert!(matches!(
        store.load_connection("unknown-field"),
        Err(ConfigError::TomlParse { .. })
    ));
    fs::remove_file(store.paths().connections_dir().join("unknown-field.toml"))
        .expect("cleanup unknown-field conn");

    // 3. ScanSpec new fields + ConnectorScopeOverride roundtrip & M3 backward compatibility
    let ulid = "01ARZ3NDEKTSV4RRFFQ69G5NEW";
    let spec = ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Connector {
            plugin_id: String::from("org.angryscan.s3"),
            connection_id: String::from("s3-prod"),
            config_redacted: serde_json::json!({
                "endpoint": "https://user:secret@s3.internal/bucket"
            }),
            scope_override: Some(ConnectorScopeOverride {
                selected_roots: vec![String::from("bucket-a")],
            }),
            exclude_globs: Vec::new(),
        },
        profile_snapshot: ScanProfileConfig::default(),
        packs_snapshot: Vec::new(),
        untrusted_packs_allowed: false,
        read_plan: ReadPlan::Full,
        include_raw_values: false,
        store_context_radius: None,
        object_stall_timeout_secs: None,
        distinct_spill_threshold_bytes: 1_048_576,
        job_id: Some(String::from("conn-scoped")),
        trigger: ScanTrigger::Manual,
        disabled_packs: vec![String::from("ru.base")],
        ocr_enabled: Some(false),
        load_profile: Some(ScanLoadProfile::Max),
    };
    store
        .save_scan_spec(ulid, &spec)
        .expect("save extended scan_spec");
    let loaded_spec = store.load_scan_spec(ulid).expect("load extended scan_spec");
    assert_eq!(loaded_spec.disabled_packs, vec![String::from("ru.base")]);
    assert_eq!(loaded_spec.ocr_enabled, Some(false));
    assert_eq!(loaded_spec.load_profile, Some(ScanLoadProfile::Max));
    match loaded_spec.source {
        ScanSpecSource::Connector {
            config_redacted,
            scope_override,
            ..
        } => {
            assert_eq!(
                config_redacted["endpoint"],
                serde_json::json!("https://s3.internal/bucket")
            );
            assert_eq!(
                scope_override,
                Some(ConnectorScopeOverride {
                    selected_roots: vec![String::from("bucket-a")],
                })
            );
        }
        other => panic!("expected Connector, got {other:?}"),
    }

    // Legacy M3 scan_spec.json without new fields parses with defaults
    let legacy_spec_ulid = "01ARZ3NDEKTSV4RRFFQ69G5OLD";
    let legacy_spec_path = store.paths().scan_spec_file(legacy_spec_ulid).unwrap();
    fs::create_dir_all(legacy_spec_path.parent().unwrap()).expect("mkdir legacy spec");
    fs::write(
        &legacy_spec_path,
        r#"{
  "schema_version": 1,
  "source": {
    "Connector": {
      "plugin_id": "org.angryscan.s3",
      "connection_id": "s3-old",
      "config_redacted": {}
    }
  },
  "profile_snapshot": {
    "schema_version": 1,
    "id": "default"
  },
  "read_plan": "Full",
  "include_raw_values": false
}"#,
    )
    .expect("write legacy scan_spec.json");
    let parsed_legacy_spec = store
        .load_scan_spec(legacy_spec_ulid)
        .expect("parse legacy scan_spec.json");
    assert_eq!(parsed_legacy_spec.disabled_packs, Vec::<String>::new());
    assert_eq!(parsed_legacy_spec.ocr_enabled, None);
    assert_eq!(parsed_legacy_spec.load_profile, None);
    assert!(matches!(
        parsed_legacy_spec.source,
        ScanSpecSource::Connector {
            scope_override: None,
            ..
        }
    ));

    // 4. ScanIndexEntry & meta.json display_name / retry_of_scan_ulid + legacy M3 meta.json
    let retry_ulid = "01ARZ3NDEKTSV4RRFFQ69G5RTY";
    let orig_ulid = "01ARZ3NDEKTSV4RRFFQ69G5ORG";
    let meta_dir = store.paths().scans_dir().join(retry_ulid);
    fs::create_dir_all(&meta_dir).expect("mkdir retry scan");
    fs::write(
        meta_dir.join("meta.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "scan_ulid": retry_ulid,
            "started_at_ns": 12345,
            "finished_at_ns": 12999,
            "status": ScanLifecycleState::Completed,
            "epoch": 0,
            "scan_profile": "default",
            "read_plan": ReadPlan::Full,
            "include_raw_values": false,
            "targets": ["/data"],
            "display_name": "Retry Nightly",
            "retry_of_scan_ulid": orig_ulid,
        }))
        .unwrap(),
    )
    .expect("write retry meta.json");

    let parsed_entry =
        ScanIndexEntry::from_meta_file(&meta_dir.join("meta.json")).expect("parse retry meta.json");
    assert_eq!(parsed_entry.display_name.as_deref(), Some("Retry Nightly"));
    assert_eq!(parsed_entry.retry_of_scan_ulid.as_deref(), Some(orig_ulid));

    // Invalid retry_of_scan_ulid rejected
    let bad_meta_dir = store.paths().scans_dir().join("01ARZ3NDEKTSV4RRFFQ69G5BAD");
    fs::create_dir_all(&bad_meta_dir).expect("mkdir bad scan");
    fs::write(
        bad_meta_dir.join("meta.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "scan_ulid": "01ARZ3NDEKTSV4RRFFQ69G5BAD",
            "started_at_ns": 12345,
            "status": ScanLifecycleState::Completed,
            "epoch": 0,
            "scan_profile": "default",
            "read_plan": ReadPlan::Full,
            "include_raw_values": false,
            "retry_of_scan_ulid": "../escape",
        }))
        .unwrap(),
    )
    .expect("write bad retry meta.json");
    assert!(matches!(
        ScanIndexEntry::from_meta_file(&bad_meta_dir.join("meta.json")),
        Err(ConfigError::InvalidId { .. })
    ));

    // Legacy M3 index.json without display_name/retry_of_scan_ulid parses cleanly
    fs::write(
        store.paths().scan_index_file(),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "entries": [{
                "scan_ulid": orig_ulid,
                "started_at_ns": 100,
                "status": ScanLifecycleState::Completed,
                "epoch": 0,
                "scan_profile": "default",
                "read_plan": ReadPlan::Full,
                "include_raw_values": false
            }]
        }))
        .unwrap(),
    )
    .expect("write legacy index.json");
    let listed = store.list_scans().expect("list legacy index.json");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].display_name, None);
    assert_eq!(listed[0].retry_of_scan_ulid, None);
}

#[test]
fn negative_validation_edge_cases_for_groups_profiles_jobs_and_index() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    // 1. CustomRuleGroupConfig schema_version != 1 and deny_unknown_fields
    let bad_ver_group = CustomRuleGroupConfig {
        schema_version: 2,
        id: String::from("bad-ver"),
        ..CustomRuleGroupConfig::default()
    };
    assert!(matches!(
        bad_ver_group.validate(),
        Err(ConfigError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 2,
            ..
        })
    ));
    assert!(
        toml::from_str::<CustomRuleGroupConfig>(
            "schema_version = 1\nid = \"x\"\nrogue_field = 123\n"
        )
        .is_err()
    );

    // 2. validate_optional_display_name: whitespace-only, control char, > 256 bytes
    for bad_name in [
        String::from("   "),
        String::from("bad\nname"),
        String::from("bad\0name"),
        "a".repeat(257),
    ] {
        let g = CustomRuleGroupConfig {
            id: String::from("bad-name"),
            name: Some(bad_name.clone()),
            ..CustomRuleGroupConfig::default()
        };
        assert!(
            matches!(g.validate(), Err(ConfigError::InvalidConfig { .. })),
            "expected InvalidConfig for rule_group.name={bad_name:?}"
        );

        let p = ScanProfileConfig {
            id: String::from("bad-name"),
            name: Some(bad_name.clone()),
            ..ScanProfileConfig::default()
        };
        assert!(matches!(
            store.save_profile(&p),
            Err(ConfigError::InvalidConfig { .. })
        ));

        let j = JobConfig {
            id: String::from("bad-name"),
            name: Some(bad_name.clone()),
            ..JobConfig::default()
        };
        assert!(matches!(
            store.save_job(&j),
            Err(ConfigError::InvalidConfig { .. })
        ));

        let c = ConnectionConfig {
            id: String::from("bad-name"),
            name: Some(bad_name),
            plugin_id: String::from("org.angryscan.s3"),
            ..ConnectionConfig::default()
        };
        assert!(matches!(
            store.save_connection(&c),
            Err(ConfigError::InvalidConfig { .. })
        ));
    }

    // 3. profile.enabled_rule_groups > MAX_RULE_GROUPS (129 entries)
    let too_many_groups_profile = ScanProfileConfig {
        id: String::from("too-many-groups"),
        enabled_rule_groups: (0..=MAX_RULE_GROUPS).map(|i| format!("g-{i:03}")).collect(),
        ..ScanProfileConfig::default()
    };
    assert!(matches!(
        store.save_profile(&too_many_groups_profile),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // 4. job.selected_roots: > 256, empty/whitespace, NUL; job.disabled_packs: invalid/empty
    let too_many_roots = JobConfig {
        id: String::from("too-many-roots"),
        connection_id: Some(String::from("s3")),
        selected_roots: (0..257).map(|i| format!("root-{i}")).collect(),
        ..JobConfig::default()
    };
    assert!(matches!(
        store.save_job(&too_many_roots),
        Err(ConfigError::InvalidConfig { .. })
    ));

    for bad_root in ["", "   ", "bad\0root"] {
        let j = JobConfig {
            id: String::from("bad-root"),
            connection_id: Some(String::from("s3")),
            selected_roots: vec![bad_root.to_owned()],
            ..JobConfig::default()
        };
        assert!(matches!(
            store.save_job(&j),
            Err(ConfigError::InvalidConfig { .. })
        ));
    }

    for bad_pack in ["", "../evil", "bad/pack"] {
        let j = JobConfig {
            id: String::from("bad-pack"),
            disabled_packs: vec![bad_pack.to_owned()],
            ..JobConfig::default()
        };
        assert!(matches!(
            store.save_job(&j),
            Err(ConfigError::InvalidId { .. })
        ));
    }

    // 5. Non-regular file (directory) at rules/<id>.toml rejected BEFORE detaching profiles
    let dir_group_path = store.paths().rule_group_file("dir-group").unwrap();
    fs::create_dir_all(&dir_group_path).expect("mkdir fake group");
    let ref_profile = ScanProfileConfig {
        id: String::from("ref-dir"),
        enabled_rule_groups: vec![String::from("dir-group")],
        ..ScanProfileConfig::default()
    };
    store.save_profile(&ref_profile).expect("save ref-dir");

    assert!(matches!(
        store.load_rule_group("dir-group"),
        Err(ConfigError::InvalidConfig { .. })
    ));
    assert!(matches!(
        store.save_rule_group(&CustomRuleGroupConfig {
            id: String::from("dir-group"),
            ..CustomRuleGroupConfig::default()
        }),
        Err(ConfigError::InvalidConfig { .. })
    ));
    assert!(matches!(
        store.delete_rule_group("dir-group", true),
        Err(ConfigError::InvalidConfig { .. })
    ));
    // Profile must remain unmodified because delete_rule_group rejected the directory early
    assert_eq!(
        store.load_profile("ref-dir").unwrap().enabled_rule_groups,
        vec![String::from("dir-group")]
    );
    fs::remove_dir(&dir_group_path).expect("cleanup dir-group");

    // 6. Symlink rejection in load/save/delete_rule_group + filtering in list_rule_groups & limit counting
    #[cfg(unix)]
    {
        let outside = temp.path().join("outside.toml");
        fs::write(&outside, "schema_version = 1\nid = \"link-grp\"\n").expect("write outside");
        let link_path = store.paths().rule_group_file("link-grp").unwrap();
        std::os::unix::fs::symlink(&outside, &link_path).expect("symlink group");

        assert!(matches!(
            store.load_rule_group("link-grp"),
            Err(ConfigError::InvalidConfig { .. })
        ));
        assert!(matches!(
            store.save_rule_group(&CustomRuleGroupConfig {
                id: String::from("link-grp"),
                ..CustomRuleGroupConfig::default()
            }),
            Err(ConfigError::InvalidConfig { .. })
        ));
        assert!(matches!(
            store.delete_rule_group("link-grp", true),
            Err(ConfigError::InvalidConfig { .. })
        ));
        // Stray file with unsafe stem + symlink must be ignored by list_rule_groups and count
        fs::write(
            store.paths().rules_dir().join("bad..stem.toml"),
            "schema_version = 1\nid = \"x\"\n",
        )
        .expect("write stray file");
        assert_eq!(
            store
                .list_rule_groups()
                .expect("list ignores symlink/stray"),
            Vec::<String>::new()
        );
        fs::remove_file(&link_path).expect("cleanup symlink");
        fs::remove_file(store.paths().rules_dir().join("bad..stem.toml")).expect("cleanup stray");
    }

    // 7. retry_of_scan_ulid validation in upsert_scan and read_valid_index fallback rebuild
    let bad_entry = ScanIndexEntry {
        scan_ulid: String::from("01ARZ3NDEKTSV4RRFFQ69G5UP1"),
        started_at_ns: 100,
        finished_at_ns: None,
        status: ScanLifecycleState::Completed,
        epoch: 0,
        scan_profile: String::from("default"),
        read_plan: ReadPlan::Full,
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        include_raw_values: false,
        targets: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: Some(String::from("../escape")),
    };
    assert!(matches!(
        store.upsert_scan(bad_entry),
        Err(ConfigError::InvalidId { .. })
    ));

    // Tamper index.json with invalid retry_of_scan_ulid -> read_valid_index rejects it and rebuilds from disk
    let good_ulid = "01ARZ3NDEKTSV4RRFFQ69G5OK1";
    let good_dir = store.paths().scans_dir().join(good_ulid);
    fs::create_dir_all(&good_dir).expect("mkdir good scan");
    fs::write(
        good_dir.join("meta.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "scan_ulid": good_ulid,
            "started_at_ns": 555,
            "status": ScanLifecycleState::Completed,
            "epoch": 0,
            "scan_profile": "default",
            "read_plan": ReadPlan::Full,
            "include_raw_values": false
        }))
        .unwrap(),
    )
    .expect("write good meta");
    fs::write(
        store.paths().scan_index_file(),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "entries": [{
                "scan_ulid": "01ARZ3NDEKTSV4RRFFQ69G5BAD",
                "started_at_ns": 999,
                "status": ScanLifecycleState::Completed,
                "epoch": 0,
                "scan_profile": "default",
                "read_plan": ReadPlan::Full,
                "include_raw_values": false,
                "retry_of_scan_ulid": "../evil"
            }]
        }))
        .unwrap(),
    )
    .expect("write poisoned index.json");
    let rebuilt = store
        .list_scans()
        .expect("list_scans rebuilds poisoned index");
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0].scan_ulid, good_ulid);
}

#[test]
fn gate1_selected_roots_display_name_and_profiles_cleanup_lock_invariants() {
    let temp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init_dirs");

    // 1. F4 (1): job.selected_roots rejects \r, \n, and serialized JSON > 64 KiB (65_536 bytes).
    for bad_root in ["bad\rroot", "bad\nroot", "bad\r\nroot"] {
        let j = JobConfig {
            id: String::from("bad-crlf-root"),
            connection_id: Some(String::from("s3")),
            selected_roots: vec![bad_root.to_owned()],
            ..JobConfig::default()
        };
        assert!(
            matches!(store.save_job(&j), Err(ConfigError::InvalidConfig { .. })),
            "expected InvalidConfig for selected_roots entry {bad_root:?}"
        );
    }

    let oversized_roots_job = JobConfig {
        id: String::from("oversized-roots"),
        connection_id: Some(String::from("s3")),
        // Serialized JSON: `["aaa..."]` = 4 + 65_533 = 65_537 > 65_536
        selected_roots: vec!["a".repeat(65_533)],
        ..JobConfig::default()
    };
    assert!(
        matches!(
            store.save_job(&oversized_roots_job),
            Err(ConfigError::InvalidConfig { .. })
        ),
        "expected InvalidConfig for serialized selected_roots JSON > 64 KiB"
    );

    let max_ok_roots_job = JobConfig {
        id: String::from("max-ok-roots"),
        connection_id: Some(String::from("s3")),
        // Serialized JSON: `["aaa..."]` = 4 + 65_532 = 65_536 == 64 KiB
        selected_roots: vec!["a".repeat(65_532)],
        ..JobConfig::default()
    };
    store
        .save_job(&max_ok_roots_job)
        .expect("serialized selected_roots JSON == 64 KiB must succeed");

    // 2. F4 (2) / F10: display_name validated in from_meta_file, upsert_scan_entry, read_valid_index.
    let bad_meta_ulid = "01ARZ3NDEKTSV4RRFFQ69G5DM1";
    let bad_meta_dir = store.paths().scans_dir().join(bad_meta_ulid);
    fs::create_dir_all(&bad_meta_dir).expect("mkdir bad meta");
    let bad_meta_path = bad_meta_dir.join("meta.json");
    fs::write(
        &bad_meta_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "scan_ulid": bad_meta_ulid,
            "started_at_ns": 100,
            "status": ScanLifecycleState::Completed,
            "epoch": 0,
            "scan_profile": "default",
            "read_plan": ReadPlan::Full,
            "include_raw_values": false,
            "display_name": "bad\nname"
        }))
        .unwrap(),
    )
    .expect("write bad meta");
    assert!(
        matches!(
            ScanIndexEntry::from_meta_file(&bad_meta_path),
            Err(ConfigError::InvalidConfig { .. })
        ),
        "from_meta_file must reject invalid display_name"
    );
    fs::remove_dir_all(&bad_meta_dir).expect("remove bad meta dir");

    for bad_name in ["   ", "bad\0name", "bad\nname", &"x".repeat(257)] {
        let bad_entry = ScanIndexEntry {
            scan_ulid: String::from("01ARZ3NDEKTSV4RRFFQ69G5DM2"),
            started_at_ns: 100,
            finished_at_ns: None,
            status: ScanLifecycleState::Completed,
            epoch: 0,
            scan_profile: String::from("default"),
            read_plan: ReadPlan::Full,
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            include_raw_values: false,
            targets: Vec::new(),
            display_name: Some(bad_name.to_owned()),
            retry_of_scan_ulid: None,
        };
        assert!(
            matches!(
                store.upsert_scan(bad_entry),
                Err(ConfigError::InvalidConfig { .. })
            ),
            "upsert_scan must reject invalid display_name {bad_name:?}"
        );
    }

    // Poison index.json with invalid display_name -> read_valid_index rejects and rebuilds from valid meta.json
    let valid_ulid = "01ARZ3NDEKTSV4RRFFQ69G5DM3";
    let valid_dir = store.paths().scans_dir().join(valid_ulid);
    fs::create_dir_all(&valid_dir).expect("mkdir valid scan");
    fs::write(
        valid_dir.join("meta.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "scan_ulid": valid_ulid,
            "started_at_ns": 555,
            "status": ScanLifecycleState::Completed,
            "epoch": 0,
            "scan_profile": "default",
            "read_plan": ReadPlan::Full,
            "include_raw_values": false,
            "display_name": "Valid Scan"
        }))
        .unwrap(),
    )
    .expect("write valid meta");
    fs::write(
        store.paths().scan_index_file(),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "entries": [{
                "scan_ulid": "01ARZ3NDEKTSV4RRFFQ69G5DM4",
                "started_at_ns": 999,
                "status": ScanLifecycleState::Completed,
                "epoch": 0,
                "scan_profile": "default",
                "read_plan": ReadPlan::Full,
                "include_raw_values": false,
                "display_name": "poison\u{0007}name"
            }]
        }))
        .unwrap(),
    )
    .expect("write poisoned index.json");
    let rebuilt = store
        .list_scans()
        .expect("list_scans rebuilds index with invalid display_name");
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0].scan_ulid, valid_ulid);
    assert_eq!(rebuilt[0].display_name.as_deref(), Some("Valid Scan"));

    // 3. F6 + Round 1 audit: cleanup_orphaned_temp_files cleans profiles_dir when rules_dir is
    //        missing (older M2/M3 workspaces), skips profiles_dir when rules_dir is a symlink,
    //        and coordinates via .rules.lock when rules_dir is a real directory.
    let orphan_profile_tmp = store.paths().profiles_dir().join(".tmp-orphan-profile");
    fs::write(&orphan_profile_tmp, "tmp").expect("write orphan profile tmp");
    fs::remove_dir_all(store.paths().rules_dir()).expect("remove rules_dir");
    let missing_report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup without rules_dir");
    assert!(
        !orphan_profile_tmp.exists(),
        "profiles_dir must be cleaned on older M2/M3 workspaces where rules_dir does not exist"
    );
    assert!(missing_report.removed_temp_files >= 1);

    fs::write(&orphan_profile_tmp, "tmp").expect("rewrite orphan profile tmp");
    #[cfg(unix)]
    {
        let external_rules = temp.path().join("external_rules");
        fs::create_dir_all(&external_rules).expect("mkdir external_rules");
        std::os::unix::fs::symlink(&external_rules, store.paths().rules_dir())
            .expect("symlink rules_dir");
        store
            .cleanup_orphaned_temp_files()
            .expect("cleanup with symlinked rules_dir");
        assert!(
            orphan_profile_tmp.exists(),
            "profiles_dir must not be cleaned without acquiring .rules.lock when rules_dir is a symlink"
        );
        fs::remove_file(store.paths().rules_dir()).expect("remove symlink rules_dir");
    }

    // Once rules_dir is a real directory again, cleanup acquires .rules.lock and removes the orphan.
    fs::create_dir_all(store.paths().rules_dir()).expect("recreate rules_dir");
    let report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup with real rules_dir");
    assert!(!orphan_profile_tmp.exists());
    assert!(report.removed_temp_files >= 1);
}
