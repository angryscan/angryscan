#![allow(clippy::too_many_lines)]

use std::fs;
use std::io::Write;

use ads_config::{
    CONFIG_SCHEMA_VERSION, ConfigError, MAX_USER_DICTIONARY_FILE_BYTES, MaskConfig,
    PluginRegistryConfig, ScanProfileConfig, UserDictionaryConfig, UserRegexConfig,
    UserSigBoundarySetting, UserSignatureConfig, WorkspacePaths, WorkspaceStore,
    load_user_dictionary_entries, resolve_user_dictionary_rule, validate_plugin_registry_config,
};
use ads_types::Severity;
use tempfile::TempDir;

#[test]
fn workspace_paths_dictionaries_and_registry_layout() {
    let dir = TempDir::new().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let paths = WorkspacePaths::installed(&config_dir, &data_dir);

    assert_eq!(paths.dictionaries_dir(), config_dir.join("dictionaries"));
    assert_eq!(
        paths.plugins_registry_dir(),
        data_dir.join("plugins").join("registry")
    );
    assert_eq!(
        paths.plugins_registry_lock_file(),
        data_dir
            .join("plugins")
            .join("registry")
            .join(".registry.lock")
    );
    assert_eq!(
        paths.plugins_registry_tuf_dir(),
        data_dir.join("plugins").join("registry").join("tuf")
    );
    assert_eq!(
        paths.plugins_registry_config_path(),
        config_dir.join("plugins").join("registry.toml")
    );

    paths.init_dirs().expect("init_dirs");
    assert!(
        paths.dictionaries_dir().is_dir(),
        "dictionaries/ must be created in init_dirs()"
    );
    assert!(
        !paths.plugins_registry_dir().exists(),
        "plugins/registry/ should be created lazily, not in init_dirs()"
    );
}

#[test]
fn plugin_registry_config_defaults_roundtrip_and_validation() {
    let dir = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(dir.path());
    store.init_dirs().expect("init_dirs");

    // Missing file returns defaults (not an error).
    let loaded = store
        .load_plugin_registry_config()
        .expect("missing registry.toml should return defaults");
    assert_eq!(loaded, PluginRegistryConfig::default());
    assert_eq!(loaded.schema_version, CONFIG_SCHEMA_VERSION);
    assert_eq!(loaded.default_url, None);
    assert_eq!(loaded.mirrors, Vec::<String>::new());
    assert!(!loaded.allow_insecure_http);

    // Valid https + absolute file:// roundtrip.
    let valid = PluginRegistryConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        default_url: Some(String::from("https://registry.example.com/ads")),
        mirrors: vec![
            String::from("https://mirror1.example.com/ads"),
            String::from("file:///opt/ads/registry"),
            String::from("file:///C:/ProgramData/ads/registry"),
        ],
        allow_insecure_http: false,
    };
    store
        .save_plugin_registry_config(&valid)
        .expect("save valid registry config");
    let roundtrip = store
        .load_plugin_registry_config()
        .expect("load saved registry config");
    assert_eq!(roundtrip, valid);

    // http:// rejected when allow_insecure_http == false.
    let http_denied = PluginRegistryConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        default_url: Some(String::from("http://registry.internal/ads")),
        mirrors: Vec::new(),
        allow_insecure_http: false,
    };
    assert!(
        validate_plugin_registry_config(&http_denied).is_err(),
        "http:// must be rejected when allow_insecure_http = false"
    );
    assert!(store.save_plugin_registry_config(&http_denied).is_err());

    // http:// allowed when allow_insecure_http == true.
    let http_allowed = PluginRegistryConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        default_url: Some(String::from("http://registry.internal/ads")),
        mirrors: vec![String::from("http://mirror.internal/ads")],
        allow_insecure_http: true,
    };
    validate_plugin_registry_config(&http_allowed)
        .expect("http:// must be allowed when allow_insecure_http = true");

    // Bad URLs: relative file://, .. in file://, NUL in file://, ftp:, javascript:, empty, relative.
    for bad_url in [
        "",
        "   ",
        "relative/path",
        "file://relative/path",
        "file://./relative",
        "file:///opt/ads/../secret",
        "file:///opt/ads/%2e./secret",
        "file:///opt/ads/.%2e/secret",
        "file:///opt/ads/%2e%2e/secret",
        "file:///opt/ads/%2fsecret",
        "file:///opt/ads/%5csecret",
        "file:///opt/ads/%00secret",
        "file:///C:",
        "file:///C:relative/path",
        "file:///opt/ads/bad\0path",
        "ftp://example.com/registry",
        "javascript:alert(1)",
        "https://",
        "http://",
        "https://?x=1",
        "https://#frag",
        "https://:8080",
        "https://user@",
        "https://user:pass@example.com/repo",
        "https://token@example.com/repo",
        "https://example.com:0/repo",
        "https://example.com:99999/repo",
        "https://[::1]:0/repo",
        "https://[::1]:99999/repo",
        "https://a:b:8080/repo",
        "https://example.com/repo?foo=bar",
        "https://example.com/repo#frag",
        "file:///opt/ads/..#x",
        "file:///opt/ads/..?x",
        "file:///opt/ads/repo?query=1",
        "file:///opt/ads/repo#frag",
        "https://example.com /path",
    ] {
        let cfg = PluginRegistryConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            default_url: Some(String::from(bad_url)),
            mirrors: Vec::new(),
            allow_insecure_http: true,
        };
        assert!(
            validate_plugin_registry_config(&cfg).is_err(),
            "URL '{bad_url}' must be rejected"
        );
    }

    // Query/fragment rejection must report query/fragment reason rather than embedded credentials.
    for query_or_frag_url in [
        "https://example.com/repo?sig=abc",
        "http://example.com/repo?sig=abc",
        "https://example.com/repo#frag",
    ] {
        let cfg = PluginRegistryConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            default_url: Some(String::from(query_or_frag_url)),
            mirrors: Vec::new(),
            allow_insecure_http: true,
        };
        let err = validate_plugin_registry_config(&cfg)
            .expect_err("query/fragment registry URL must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("must not contain query '?' or fragment '#'"),
            "expected query/fragment reason for '{query_or_frag_url}', got: {msg}"
        );
    }

    // Wrong schema_version rejected.
    let bad_ver = PluginRegistryConfig {
        schema_version: 2,
        ..PluginRegistryConfig::default()
    };
    assert!(matches!(
        validate_plugin_registry_config(&bad_ver),
        Err(ConfigError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 2,
            ..
        })
    ));

    // Unknown field in TOML rejected.
    let reg_path = store.paths().plugins_registry_config_path();
    fs::write(&reg_path, "schema_version = 1\nunknown_field = true\n")
        .expect("write unknown field");
    assert!(
        store.load_plugin_registry_config().is_err(),
        "unknown field must be rejected"
    );
}

#[test]
fn user_dictionary_profile_validation_does_not_read_disk_and_checks_invariants() {
    let dir = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(dir.path());
    store.init_dirs().expect("init_dirs");

    // Path pointing to nonexistent file is accepted by profile validation (does not touch disk).
    let mut profile = ScanProfileConfig {
        id: String::from("dict-test"),
        user_dictionaries: vec![
            UserDictionaryConfig {
                key: String::from("user.dict.path_missing"),
                entries: None,
                path: Some(String::from("dictionaries/does_not_exist_yet.txt")),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: true,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            },
            UserDictionaryConfig {
                key: String::from("user.dict.inline"),
                entries: Some(vec![
                    String::from("#confidential"),
                    String::from("  padded  "),
                ]),
                path: None,
                severity: Severity::Medium,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            },
        ],
        ..ScanProfileConfig::default()
    };
    store
        .save_profile(&profile)
        .expect("profile validation must not require path file to exist on disk");
    let loaded = store.load_profile("dict-test").expect("load profile");
    assert_eq!(loaded.user_dictionaries.len(), 2);

    // Inline entries preserve "#confidential" and surrounding whitespace verbatim.
    let resolved_inline = resolve_user_dictionary_rule(&loaded.user_dictionaries[1], None)
        .expect("resolve inline dictionary");
    assert_eq!(
        resolved_inline.entries,
        vec![String::from("#confidential"), String::from("  padded  ")]
    );

    // entries = Some(vec![]) + path = Some(...) must fail (mutually exclusive).
    profile.user_dictionaries = vec![UserDictionaryConfig {
        key: String::from("user.dict.both"),
        entries: Some(Vec::new()),
        path: Some(String::from("dictionaries/a.txt")),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    }];
    assert!(store.save_profile(&profile).is_err());

    // Both None must fail.
    profile.user_dictionaries = vec![UserDictionaryConfig {
        key: String::from("user.dict.neither"),
        entries: None,
        path: None,
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    }];
    assert!(store.save_profile(&profile).is_err());

    // Empty string "" in inline entries must fail.
    profile.user_dictionaries = vec![UserDictionaryConfig {
        key: String::from("user.dict.empty_item"),
        entries: Some(vec![String::from("ok"), String::new()]),
        path: None,
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    }];
    assert!(store.save_profile(&profile).is_err());

    // Path traversal in relative path must fail.
    profile.user_dictionaries = vec![UserDictionaryConfig {
        key: String::from("user.dict.traversal"),
        entries: None,
        path: Some(String::from("../outside.txt")),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    }];
    assert!(store.save_profile(&profile).is_err());

    // Inline entry > 4096 bytes must fail.
    profile.user_dictionaries = vec![UserDictionaryConfig {
        key: String::from("user.dict.too_long_entry"),
        entries: Some(vec!["x".repeat(4097)]),
        path: None,
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    }];
    assert!(store.save_profile(&profile).is_err());

    // Inline entries > 100_000 must fail.
    profile.user_dictionaries = vec![UserDictionaryConfig {
        key: String::from("user.dict.too_many_inline"),
        entries: Some(vec![String::from("x"); 100_001]),
        path: None,
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    }];
    assert!(store.save_profile(&profile).is_err());

    // Control / NUL mask_char must fail.
    for bad_char in ['\0', '\n'] {
        profile.user_dictionaries = vec![UserDictionaryConfig {
            key: String::from("user.dict.bad_mask"),
            entries: Some(vec![String::from("ALPHA")]),
            path: None,
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact(bad_char),
            enabled: true,
        }];
        assert!(
            store.save_profile(&profile).is_err(),
            "mask_char {bad_char:?} must be rejected"
        );
    }

    // Key collision with user_signatures and user_regexes must fail.
    let mut collision_sig = ScanProfileConfig {
        id: String::from("dict-collision-sig"),
        user_signatures: vec![UserSignatureConfig {
            key: String::from("user.shared.key"),
            literal: String::from("SECRET"),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("user.shared.key"),
            entries: Some(vec![String::from("ALPHA")]),
            path: None,
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    assert!(store.save_profile(&collision_sig).is_err());

    collision_sig.user_signatures.clear();
    collision_sig.user_regexes = vec![UserRegexConfig {
        key: String::from("user.shared.key"),
        pattern: String::from("[A-Z]{4}"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    }];
    assert!(store.save_profile(&collision_sig).is_err());

    // resolve_user_dictionary_rule preserves the real dictionary key in path errors.
    let rel_dict = UserDictionaryConfig {
        key: String::from("user.dict.named_err"),
        entries: None,
        path: Some(String::from("dictionaries/missing.txt")),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    };
    let err = resolve_user_dictionary_rule(&rel_dict, None).expect_err("must fail without dir");
    assert!(
        err.to_string().contains("user.dict.named_err"),
        "error should include dictionary key: {err}"
    );
}

#[test]
fn user_dictionary_file_loading_bom_crlf_comments_and_security_limits() {
    let dir = TempDir::new().expect("tempdir");
    let config_dir = dir.path().join("ws");
    let dict_dir = config_dir.join("dictionaries");
    fs::create_dir_all(&dict_dir).expect("create dict dir");

    // Valid file with UTF-8 BOM, CRLF, leading/trailing spaces, # comments, blank lines.
    let valid_file = dict_dir.join("terms.txt");
    fs::write(
        &valid_file,
        "\u{FEFF}# comment at top\r\n   # indented comment\r\n\r\n  Проект Альфа  \r\nSecretCode-42\n   \n",
    )
    .expect("write terms.txt");
    let entries = load_user_dictionary_entries("dictionaries/terms.txt", Some(&config_dir))
        .expect("load valid dict file");
    assert_eq!(entries, vec!["Проект Альфа", "SecretCode-42"]);

    // Relative path without config_dir fails.
    assert!(load_user_dictionary_entries("dictionaries/terms.txt", None).is_err());

    // Path traversal fails.
    let outside = dir.path().join("outside.txt");
    fs::write(&outside, "secret\n").expect("write outside");
    assert!(load_user_dictionary_entries("../outside.txt", Some(&config_dir)).is_err());

    // Symlink escape outside config_dir fails.
    #[cfg(unix)]
    {
        let link_path = dict_dir.join("escape.txt");
        std::os::unix::fs::symlink(&outside, &link_path).expect("symlink");
        assert!(
            load_user_dictionary_entries("dictionaries/escape.txt", Some(&config_dir)).is_err(),
            "symlink escaping config_dir must be rejected"
        );
    }

    // Empty / comments-only file fails.
    let comments_only = dict_dir.join("comments_only.txt");
    fs::write(
        &comments_only,
        "\u{FEFF}# only comments\r\n   \n# another\n",
    )
    .expect("write comments_only");
    assert!(
        load_user_dictionary_entries("dictionaries/comments_only.txt", Some(&config_dir)).is_err()
    );

    // File > 16 MiB fails.
    let oversized = dict_dir.join("oversized.txt");
    {
        let mut f = fs::File::create(&oversized).expect("create oversized");
        let chunk = vec![b'a'; 1024 * 1024];
        for _ in 0..16 {
            f.write_all(&chunk).expect("write chunk");
        }
        f.write_all(b"x").expect("write +1 byte");
    }
    assert!(fs::metadata(&oversized).expect("meta").len() > MAX_USER_DICTIONARY_FILE_BYTES as u64);
    assert!(
        load_user_dictionary_entries("dictionaries/oversized.txt", Some(&config_dir)).is_err(),
        "file > 16 MiB must be rejected"
    );

    // > 100_000 non-empty entries (before deduplication!) fails.
    let too_many = dict_dir.join("too_many.txt");
    {
        let mut buf = String::with_capacity(100_001 * 2);
        for _ in 0..100_001 {
            buf.push_str("a\n");
        }
        fs::write(&too_many, buf).expect("write too_many");
    }
    assert!(
        load_user_dictionary_entries("dictionaries/too_many.txt", Some(&config_dir)).is_err(),
        "> 100_000 non-empty entries before deduplication must be rejected"
    );

    // Entry > 4096 bytes in dictionary file must fail.
    let long_entry = dict_dir.join("long_entry.txt");
    fs::write(&long_entry, format!("{}\n", "z".repeat(4097))).expect("write long_entry");
    assert!(
        load_user_dictionary_entries("dictionaries/long_entry.txt", Some(&config_dir)).is_err(),
        "entry > 4096 bytes in dictionary file must be rejected"
    );
}

#[test]
fn cleanup_orphaned_temp_files_cleans_registry_tuf_staging_and_preserves_lock_and_active_gen() {
    use fs4::fs_std::FileExt;

    let dir = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(dir.path());
    store.init_dirs().expect("init_dirs");

    let reg_dir = store.paths().plugins_registry_dir();
    let tuf_dir = store.paths().plugins_registry_tuf_dir();
    let lock_path = store.paths().plugins_registry_lock_file();
    let active_gen = tuf_dir.join("gen-0001");
    let orphan_stage = tuf_dir.join("stage-9999");

    fs::create_dir_all(&active_gen).expect("create active gen");
    fs::create_dir_all(&orphan_stage).expect("create orphan stage");
    fs::write(&lock_path, b"").expect("create lock file");
    fs::write(reg_dir.join(".tmp1234"), b"orphan").expect("write reg tmp");
    fs::write(tuf_dir.join(".tmp5678"), b"orphan").expect("write tuf tmp");
    fs::write(
        tuf_dir.join("current.json"),
        br#"{"generation":"gen-0001"}"#,
    )
    .expect("write current.json");
    fs::write(active_gen.join("root.json"), b"{}").expect("write root.json");
    fs::write(orphan_stage.join("root.json"), b"{}").expect("write staged root.json");

    // While another handle holds an exclusive lock on .registry.lock, cleanup must skip registry staging/tmps.
    {
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock file");
        FileExt::lock_exclusive(&lock_file).expect("acquire exclusive lock");

        let skipped_report = store
            .cleanup_orphaned_temp_files()
            .expect("cleanup while locked");
        assert_eq!(skipped_report.removed_temp_files, 0);
        assert!(orphan_stage.is_dir(), "locked stage dir must be preserved");
        assert!(reg_dir.join(".tmp1234").is_file());
        assert!(tuf_dir.join(".tmp5678").is_file());

        let _ = FileExt::unlock(&lock_file);
    }

    // Once unlocked, cleanup removes orphan .tmp* files and stage-* dir, preserving .registry.lock,
    // current.json, and active gen-0001.
    let report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup when unlocked");
    assert_eq!(report.removed_temp_files, 3);
    assert!(lock_path.is_file(), ".registry.lock must be preserved");
    assert!(
        tuf_dir.join("current.json").is_file(),
        "current.json must be preserved"
    );
    assert!(
        active_gen.join("root.json").is_file(),
        "active generation must be preserved"
    );
    assert!(!reg_dir.join(".tmp1234").exists());
    assert!(!tuf_dir.join(".tmp5678").exists());
    assert!(!orphan_stage.exists());
}
