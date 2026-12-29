use std::fs;

use ads_config::{
    ALLOWLIST_FILE_NAME, AllowlistConfig, AllowlistValueEntry, CONFIG_SCHEMA_VERSION, ConfigError,
    MAX_ALLOWLIST_DETECTOR_KEY_BYTES, MAX_ALLOWLIST_NOTE_BYTES, WorkspacePaths, WorkspaceStore,
    canonicalize_hex_32, decode_hex_32, encode_hex_32,
};
use ads_reveal::FileLockGuard;
use ads_types::Hmac256;
use tempfile::TempDir;

fn hex32(byte: u8) -> String {
    encode_hex_32(&[byte; 32])
}

#[test]
fn load_allowlist_on_clean_workspace_returns_default() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    assert!(!store.paths().allowlist_file().exists());
    let loaded = store.load_allowlist().expect("load default allowlist");
    assert_eq!(loaded, AllowlistConfig::default());
    assert_eq!(loaded.schema_version, CONFIG_SCHEMA_VERSION);
    assert_eq!(loaded.ignored_paths, Vec::<String>::new());
    assert_eq!(loaded.ignored_values, Vec::<AllowlistValueEntry>::new());
    assert!(
        !store.paths().allowlist_file().exists(),
        "load_allowlist must not create allowlist.toml on clean workspace"
    );
}

#[test]
fn portable_vs_installed_allowlist_file_locations() {
    let temp = TempDir::new().expect("temp dir");

    let portable_root = temp.path().join("portable");
    let portable_paths = WorkspacePaths::portable(&portable_root);
    assert_eq!(
        portable_paths.allowlist_file(),
        portable_root.join(ALLOWLIST_FILE_NAME)
    );
    assert_eq!(
        portable_paths.allowlist_lock_file(),
        portable_root.join(".allowlist.lock")
    );

    let cfg_dir = temp.path().join("installed-cfg");
    let data_dir = temp.path().join("installed-data");
    let installed_paths = WorkspacePaths::installed(&cfg_dir, &data_dir);
    assert_eq!(
        installed_paths.allowlist_file(),
        cfg_dir.join(ALLOWLIST_FILE_NAME)
    );
    assert_eq!(
        installed_paths.allowlist_lock_file(),
        cfg_dir.join(".allowlist.lock")
    );

    let store = WorkspaceStore::new(installed_paths);
    store.init_dirs().expect("init installed dirs");
    assert!(
        store
            .add_allowlist_path("**/fixtures/**")
            .expect("add path in installed workspace")
    );
    assert!(cfg_dir.join(ALLOWLIST_FILE_NAME).is_file());
    assert!(!data_dir.join(ALLOWLIST_FILE_NAME).exists());
}

#[test]
fn save_and_load_allowlist_roundtrip_permissions_and_symlink_rejection() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let cfg = AllowlistConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        ignored_paths: vec![String::from("**/fixtures/**"), String::from("tests/*.csv")],
        ignored_values: vec![
            AllowlistValueEntry {
                value_hmac_hex: hex32(0xab),
                key_id_hex: hex32(0x11),
                detector_key: Some(String::from("ru.phone")),
                note: Some(String::from("Test fixture phone")),
                created_at_ns: 1_700_000_000_000_000_000,
            },
            AllowlistValueEntry {
                value_hmac_hex: hex32(0xcd),
                key_id_hex: hex32(0x22),
                detector_key: None,
                note: None,
                created_at_ns: 0,
            },
        ],
    };

    store.save_allowlist(&cfg).expect("save allowlist");
    let loaded = store.load_allowlist().expect("load allowlist");
    assert_eq!(loaded, cfg);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let file_mode = fs::metadata(store.paths().allowlist_file())
            .expect("allowlist metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "allowlist.toml must have 0600 mode");

        let lock_mode = fs::metadata(store.paths().allowlist_lock_file())
            .expect("allowlist lock metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(lock_mode, 0o600, ".allowlist.lock must have 0600 mode");

        // Replacing an overly permissive existing file must restore 0600.
        fs::set_permissions(
            store.paths().allowlist_file(),
            fs::Permissions::from_mode(0o644),
        )
        .expect("chmod 0644");
        store
            .save_allowlist(&cfg)
            .expect("re-save allowlist restores 0600");
        let restored_mode = fs::metadata(store.paths().allowlist_file())
            .expect("restored metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(restored_mode, 0o600);

        // Symlink rejection via O_NOFOLLOW on load and save.
        let real_target = temp.path().join("external_target.toml");
        fs::write(&real_target, "schema_version = 1\n").expect("write target");
        fs::remove_file(store.paths().allowlist_file()).expect("remove regular allowlist");
        symlink(&real_target, store.paths().allowlist_file()).expect("create symlink");

        assert!(
            matches!(
                store.load_allowlist(),
                Err(ConfigError::InvalidConfig { .. })
            ),
            "load_allowlist must reject symlink"
        );
        assert!(
            matches!(
                store.save_allowlist(&cfg),
                Err(ConfigError::InvalidConfig { .. })
            ),
            "save_allowlist must reject symlink"
        );
        fs::remove_file(store.paths().allowlist_file()).expect("remove symlink");
    }

    // Non-regular path (directory) at allowlist_file() must be rejected on load and save.
    let _ = fs::remove_file(store.paths().allowlist_file());
    fs::create_dir(store.paths().allowlist_file()).expect("create dir at allowlist path");
    assert!(
        matches!(
            store.load_allowlist(),
            Err(ConfigError::InvalidConfig { .. })
        ),
        "load_allowlist must reject directory"
    );
    assert!(
        matches!(
            store.save_allowlist(&cfg),
            Err(ConfigError::InvalidConfig { .. })
        ),
        "save_allowlist must reject directory"
    );
    fs::remove_dir(store.paths().allowlist_file()).expect("remove dir");
}

#[test]
#[allow(clippy::too_many_lines)]
fn hex_validation_canonicalization_unknown_fields_and_note_limits() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    // Helper codec round-trip
    let raw_bytes = [0x9fu8; 32];
    let encoded = encode_hex_32(&raw_bytes);
    assert_eq!(encoded, "9f".repeat(32));
    assert_eq!(decode_hex_32(&encoded).expect("decode lower"), raw_bytes);
    assert_eq!(
        decode_hex_32(&encoded.to_uppercase()).expect("decode upper"),
        raw_bytes
    );
    assert_eq!(
        canonicalize_hex_32(&encoded.to_uppercase()).expect("canonicalize"),
        encoded
    );

    // Uppercase hex canonicalizes to lowercase on save/load
    let upper_cfg = AllowlistConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        ignored_paths: Vec::new(),
        ignored_values: vec![AllowlistValueEntry {
            value_hmac_hex: "AB".repeat(32),
            key_id_hex: "CD".repeat(32),
            detector_key: Some(String::from("ru.inn")),
            note: Some("x".repeat(MAX_ALLOWLIST_NOTE_BYTES)),
            created_at_ns: 42,
        }],
    };
    store
        .save_allowlist(&upper_cfg)
        .expect("save uppercase hex allowlist");
    let loaded = store.load_allowlist().expect("load canonicalized");
    assert_eq!(loaded.ignored_values[0].value_hmac_hex, "ab".repeat(32));
    assert_eq!(loaded.ignored_values[0].key_id_hex, "cd".repeat(32));

    // Invalid hex lengths and non-hex characters rejected for both value_hmac_hex and key_id_hex
    let bad_hex_cases = [
        "a".repeat(63),
        "a".repeat(65),
        "z".repeat(64),
        format!(" {}", "a".repeat(63)),
        String::new(),
    ];
    for bad in &bad_hex_cases {
        let bad_hmac = AllowlistValueEntry {
            value_hmac_hex: bad.clone(),
            key_id_hex: hex32(0x11),
            detector_key: None,
            note: None,
            created_at_ns: 0,
        };
        assert!(
            matches!(
                store.add_allowlist_value(bad_hmac),
                Err(ConfigError::InvalidConfig { .. })
            ),
            "expected error for bad value_hmac_hex={bad:?}"
        );

        let bad_key = AllowlistValueEntry {
            value_hmac_hex: hex32(0x11),
            key_id_hex: bad.clone(),
            detector_key: None,
            note: None,
            created_at_ns: 0,
        };
        assert!(
            matches!(
                store.add_allowlist_value(bad_key),
                Err(ConfigError::InvalidConfig { .. })
            ),
            "expected error for bad key_id_hex={bad:?}"
        );
    }

    // Note > 512 bytes or containing NUL / control chars rejected
    for bad_note in [
        "x".repeat(MAX_ALLOWLIST_NOTE_BYTES + 1),
        String::from("hello\0world"),
        String::from("line1\nline2"),
        String::from("bell\x07"),
    ] {
        let bad_entry = AllowlistValueEntry {
            value_hmac_hex: hex32(0x11),
            key_id_hex: hex32(0x22),
            detector_key: None,
            note: Some(bad_note.clone()),
            created_at_ns: 0,
        };
        assert!(
            matches!(
                store.add_allowlist_value(bad_entry),
                Err(ConfigError::InvalidConfig { .. })
            ),
            "expected error for bad note={bad_note:?}"
        );
    }

    // Invalid detector_key rejected (including > MAX_ALLOWLIST_DETECTOR_KEY_BYTES)
    let overlong_det = "d".repeat(MAX_ALLOWLIST_DETECTOR_KEY_BYTES + 1);
    for bad_det in [
        "",
        "   ",
        " ru.phone",
        "ru.phone\0",
        "ru.phone\n",
        overlong_det.as_str(),
    ] {
        let bad_entry = AllowlistValueEntry {
            value_hmac_hex: hex32(0x11),
            key_id_hex: hex32(0x22),
            detector_key: Some(bad_det.to_owned()),
            note: None,
            created_at_ns: 0,
        };
        assert!(
            matches!(
                store.add_allowlist_value(bad_entry),
                Err(ConfigError::InvalidConfig { .. })
            ),
            "expected error for bad detector_key={bad_det:?}"
        );
    }

    // Unknown field (raw_value) rejected by deny_unknown_fields (Zero-PII invariant)
    fs::write(
        store.paths().allowlist_file(),
        format!(
            "schema_version = 1\n\n[[ignored_values]]\nvalue_hmac_hex = \"{}\"\nkey_id_hex = \"{}\"\nraw_value = \"4111111111111111\"\n",
            hex32(0x11),
            hex32(0x22)
        ),
    )
    .expect("write raw_value allowlist");
    assert!(matches!(
        store.load_allowlist(),
        Err(ConfigError::TomlParse { .. })
    ));

    // Top-level unknown field rejected
    fs::write(
        store.paths().allowlist_file(),
        "schema_version = 1\nraw_values = [\"4111\"]\n",
    )
    .expect("write top-level unknown field");
    assert!(matches!(
        store.load_allowlist(),
        Err(ConfigError::TomlParse { .. })
    ));

    // Unsupported schema_version rejected
    fs::write(store.paths().allowlist_file(), "schema_version = 2\n")
        .expect("write schema_version = 2");
    assert!(matches!(
        store.load_allowlist(),
        Err(ConfigError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 2,
            ..
        })
    ));

    // Deduplication on load_allowlist preserves first-seen order across mixed-case hex duplicates
    let dup_toml = format!(
        r#"
schema_version = 1
ignored_paths = ["**/b/**", "**/a/**", "**/b/**"]

[[ignored_values]]
value_hmac_hex = "{}"
key_id_hex = "{}"
detector_key = "ru.phone"
note = "first"

[[ignored_values]]
value_hmac_hex = "{}"
key_id_hex = "{}"
detector_key = "ru.phone"
note = "duplicate-upper"

[[ignored_values]]
value_hmac_hex = "{}"
key_id_hex = "{}"
note = "second"
"#,
        "aa".repeat(32),
        "11".repeat(32),
        "AA".repeat(32),
        "11".repeat(32),
        "bb".repeat(32),
        "22".repeat(32),
    );
    fs::write(store.paths().allowlist_file(), dup_toml).expect("write duplicate allowlist");
    let deduped = store.load_allowlist().expect("load deduped allowlist");
    assert_eq!(
        deduped.ignored_paths,
        vec![String::from("**/b/**"), String::from("**/a/**")]
    );
    assert_eq!(deduped.ignored_values.len(), 2);
    assert_eq!(deduped.ignored_values[0].note.as_deref(), Some("first"));
    assert_eq!(deduped.ignored_values[1].note.as_deref(), Some("second"));
}

#[test]
fn key_id_isolation_and_detector_key_matching() {
    let hm_1 = Hmac256([0x11; 32]);
    let hm_2 = Hmac256([0x22; 32]);
    let hm_3 = Hmac256([0x33; 32]);
    let key_id_a = [0xaa; 32];
    let key_id_b = [0xbb; 32];

    let cfg = AllowlistConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        ignored_paths: Vec::new(),
        ignored_values: vec![
            AllowlistValueEntry {
                value_hmac_hex: encode_hex_32(hm_1.as_bytes()),
                key_id_hex: encode_hex_32(&key_id_a),
                detector_key: Some(String::from("ru.phone")),
                note: None,
                created_at_ns: 1,
            },
            AllowlistValueEntry {
                value_hmac_hex: encode_hex_32(hm_2.as_bytes()),
                key_id_hex: encode_hex_32(&key_id_a),
                detector_key: None,
                note: None,
                created_at_ns: 2,
            },
        ],
    };

    assert!(cfg.matches_value(&hm_1, &key_id_a, Some("ru.phone")));
    assert!(!cfg.matches_value(&hm_1, &key_id_b, Some("ru.phone")));
    assert!(!cfg.matches_value(&hm_1, &key_id_a, Some("ru.inn")));
    assert!(!cfg.matches_value(&hm_1, &key_id_a, None));

    // Wildcard detector_key = None matches any detector under the same key_id
    assert!(cfg.matches_value(&hm_2, &key_id_a, Some("ru.phone")));
    assert!(cfg.matches_value(&hm_2, &key_id_a, Some("ru.inn")));
    assert!(cfg.matches_value(&hm_2, &key_id_a, None));
    assert!(!cfg.matches_value(&hm_2, &key_id_b, Some("ru.phone")));

    assert!(!cfg.matches_value(&hm_3, &key_id_a, Some("ru.phone")));
}

#[test]
fn crud_value_and_path_operations_idempotency_and_validation() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let entry = AllowlistValueEntry {
        value_hmac_hex: "AA".repeat(32),
        key_id_hex: "BB".repeat(32),
        detector_key: Some(String::from("ru.phone")),
        note: Some(String::from("initial note")),
        created_at_ns: 100,
    };

    // Add -> true, duplicate add -> false
    assert!(store.add_allowlist_value(entry.clone()).expect("first add"));
    assert!(
        !store
            .add_allowlist_value(entry.clone())
            .expect("duplicate add is idempotent")
    );

    // Updating metadata on same key -> true without duplicating
    let mut updated = entry.clone();
    updated.note = Some(String::from("updated note"));
    assert!(store.add_allowlist_value(updated).expect("update entry"));
    let loaded = store.load_allowlist().expect("load after update");
    assert_eq!(loaded.ignored_values.len(), 1);
    assert_eq!(
        loaded.ignored_values[0].note.as_deref(),
        Some("updated note")
    );

    // Different detector_key -> distinct entry
    let other_det = AllowlistValueEntry {
        value_hmac_hex: "aa".repeat(32),
        key_id_hex: "bb".repeat(32),
        detector_key: None,
        note: None,
        created_at_ns: 200,
    };
    assert!(
        store
            .add_allowlist_value(other_det)
            .expect("add wildcard detector entry")
    );
    assert_eq!(
        store.load_allowlist().expect("load").ignored_values.len(),
        2
    );

    // Remove by uppercase hex -> true, second remove -> false
    assert!(
        store
            .remove_allowlist_value(&"AA".repeat(32), &"BB".repeat(32), Some("ru.phone"))
            .expect("remove existing")
    );
    assert!(
        !store
            .remove_allowlist_value(&"aa".repeat(32), &"bb".repeat(32), Some("ru.phone"))
            .expect("remove absent")
    );
    assert!(matches!(
        store.remove_allowlist_value("short", &"bb".repeat(32), None),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Path CRUD + validation
    assert!(
        store
            .add_allowlist_path("**/fixtures/**")
            .expect("add glob")
    );
    assert!(
        !store
            .add_allowlist_path("**/fixtures/**")
            .expect("duplicate glob is idempotent")
    );
    assert!(
        store
            .remove_allowlist_path("**/fixtures/**")
            .expect("remove glob")
    );
    assert!(
        !store
            .remove_allowlist_path("**/fixtures/**")
            .expect("remove absent glob")
    );

    // Valid character classes (ranges, leading/trailing '-', leading ']') and escaped metacharacters are accepted
    for valid_glob in [
        "logs/[a-z]*.csv",
        "logs/[-a].csv",
        "logs/[a-].csv",
        "foo[-az].txt",
        "foo[az-].txt",
        "foo[]a].txt",
        "foo[!]a].txt",
        "foo[^]a].txt",
        r"foo\[bar.txt",
        r"foo\{bar.txt",
        r"foo\}bar.txt",
        r"foo[\]].txt",
    ] {
        assert!(
            store.add_allowlist_path(valid_glob).expect("valid glob"),
            "expected valid glob={valid_glob:?} to be accepted"
        );
    }

    for bad_glob in [
        "",
        "   ",
        "bad\0glob",
        "bad\nglob",
        "bad\rglob",
        "[unclosed_glob",
        "[]",
        "[!]",
        "[^]",
        "[z-a]",
        "[9-0]",
        "{a,b",
        "a}",
        r"foo[0\-9].txt",
        r"foo[a\-Z].txt",
        r"foo[a-\z].txt",
        r"foo[a-\",
        r"foo[a\",
        r"foo\",
    ] {
        assert!(
            matches!(
                store.add_allowlist_path(bad_glob),
                Err(ConfigError::InvalidConfig { .. })
            ),
            "expected InvalidConfig for bad glob={bad_glob:?}"
        );
    }
}

#[test]
fn cleanup_orphaned_temp_files_handles_allowlist_temps_and_preserves_inflight() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    store
        .add_allowlist_path("**/fixtures/**")
        .expect("create allowlist");

    // 1. Orphaned allowlist temp file is cleaned up when lock is not held
    let orphan_tmp = store.paths().config_dir().join(".tmp_allowlist_orphan1");
    fs::write(&orphan_tmp, b"orphan").expect("write orphan allowlist tmp");

    let report = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup orphaned temp files");
    assert_eq!(report.removed_temp_files, 1);
    assert!(!orphan_tmp.exists());
    assert!(store.paths().allowlist_file().is_file());
    assert!(store.paths().allowlist_lock_file().is_file());

    // 2. While .allowlist.lock is held, in-flight .tmp_allowlist_* must NOT be removed
    let _lock = FileLockGuard::acquire_exclusive_restricted(&store.paths().allowlist_lock_file())
        .expect("hold allowlist lock");
    let inflight_tmp = store.paths().config_dir().join(".tmp_allowlist_inflight");
    fs::write(&inflight_tmp, b"inflight").expect("write inflight allowlist tmp");

    let report_locked = store
        .cleanup_orphaned_temp_files()
        .expect("cleanup while allowlist locked");
    assert_eq!(report_locked.removed_temp_files, 0);
    assert!(
        inflight_tmp.is_file(),
        "in-flight .tmp_allowlist_* must be preserved while .allowlist.lock is held"
    );
}

#[test]
fn concurrent_load_and_save_allowlist_does_not_fail_with_invalid_config() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    let temp = TempDir::new().expect("temp dir");
    let store = Arc::new(WorkspaceStore::portable(temp.path()));
    store.init_dirs().expect("init dirs");

    let mut initial = AllowlistConfig::default();
    initial.ignored_paths.push(String::from("**/seed/**"));
    store.save_allowlist(&initial).expect("initial save");

    let done = Arc::new(AtomicBool::new(false));
    let reader_store = Arc::clone(&store);
    let reader_done = Arc::clone(&done);
    let reader = thread::spawn(move || {
        let mut reads = 0usize;
        while !reader_done.load(Ordering::Acquire) || reads < 50 {
            let loaded = reader_store
                .load_allowlist()
                .expect("concurrent load_allowlist must not fail with InvalidConfig");
            assert_eq!(loaded.schema_version, CONFIG_SCHEMA_VERSION);
            reads += 1;
        }
    });

    for idx in 0..150usize {
        let mut cfg = AllowlistConfig::default();
        cfg.ignored_paths.push(format!("**/iter-{idx}/**"));
        store.save_allowlist(&cfg).expect("save_allowlist");
    }
    done.store(true, Ordering::Release);
    reader.join().expect("reader thread joined");
}

#[cfg(unix)]
#[test]
fn allowlist_lock_symlink_is_rejected_without_modifying_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path());
    store.init_dirs().expect("init dirs");

    let target = temp.path().join("outside_target.txt");
    fs::write(&target, b"untouched-content").expect("write target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let lock_path = store.paths().allowlist_lock_file();
    symlink(&target, &lock_path).expect("create symlink at .allowlist.lock");

    // 1. save_allowlist must reject symlinked .allowlist.lock without touching target permissions/content
    let err = store
        .add_allowlist_path("**/secret/**")
        .expect_err("symlinked .allowlist.lock must be rejected");
    assert!(
        matches!(err, ConfigError::InvalidConfig { .. }),
        "expected InvalidConfig for symlinked .allowlist.lock, got {err:?}"
    );
    assert_eq!(
        fs::read(&target).expect("read target"),
        b"untouched-content"
    );
    assert_eq!(
        fs::metadata(&target)
            .expect("target meta")
            .permissions()
            .mode()
            & 0o777,
        0o644,
        "target file permissions must not be modified through symlinked .allowlist.lock"
    );

    // 2. cleanup_orphaned_temp_files with an orphan .tmp_allowlist_* must also reject symlinked lock
    let orphan_tmp = store.paths().config_dir().join(".tmp_allowlist_orphan");
    fs::write(&orphan_tmp, b"orphan").expect("write orphan tmp");
    let cleanup_err = store
        .cleanup_orphaned_temp_files()
        .expect_err("cleanup must reject symlinked .allowlist.lock");
    assert!(
        matches!(cleanup_err, ConfigError::InvalidConfig { .. }),
        "expected InvalidConfig from cleanup on symlinked .allowlist.lock, got {cleanup_err:?}"
    );
    assert_eq!(
        fs::metadata(&target)
            .expect("target meta after cleanup")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
}
