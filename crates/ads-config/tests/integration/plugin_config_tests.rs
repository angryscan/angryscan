use std::collections::BTreeMap;
use std::fs;

use ads_config::{
    CONFIG_SCHEMA_VERSION, ConfigError, ExtractorTierSetting, IsolationOverride, PluginStateConfig,
    PluginTrustConfig, WorkspacePaths, WorkspaceStore,
};
use ed25519_dalek::SigningKey;
use tempfile::TempDir;

#[test]
fn workspace_paths_separates_plugin_config_and_modules_in_portable_and_installed_modes() {
    let tmp = TempDir::new().expect("tempdir");

    let portable_root = tmp.path().join("portable-ws");
    let portable = WorkspacePaths::portable(&portable_root);
    assert_eq!(portable.plugins_config_dir(), portable_root.join("plugins"));
    assert_eq!(
        portable.plugins_modules_dir(),
        portable_root.join("plugins").join("modules")
    );
    assert_eq!(
        portable.plugins_trust_path(),
        portable_root.join("plugins").join("trust.toml")
    );
    assert_eq!(
        portable.plugins_state_path(),
        portable_root.join("plugins").join("state.toml")
    );
    assert_eq!(
        portable.plugins_module_config_dir(),
        portable_root.join("plugins").join("config")
    );
    assert_eq!(
        portable
            .plugin_config_path("ads-extractor-sqlite")
            .expect("valid plugin id"),
        portable_root
            .join("plugins")
            .join("config")
            .join("ads-extractor-sqlite.toml")
    );
    assert!(matches!(
        portable.plugin_config_path("../escape"),
        Err(ConfigError::InvalidId { .. })
    ));

    portable.init_dirs().expect("init portable dirs");
    assert!(portable.plugins_config_dir().is_dir());
    assert!(portable.plugins_module_config_dir().is_dir());
    assert!(portable.plugins_modules_dir().is_dir());

    let cfg_dir = tmp.path().join("installed-cfg");
    let data_dir = tmp.path().join("installed-data");
    let installed = WorkspacePaths::installed(&cfg_dir, &data_dir);
    assert_eq!(installed.plugins_config_dir(), cfg_dir.join("plugins"));
    assert_eq!(
        installed.plugins_modules_dir(),
        data_dir.join("plugins").join("modules")
    );
    assert_eq!(
        installed.plugins_trust_path(),
        cfg_dir.join("plugins").join("trust.toml")
    );
    assert_eq!(
        installed.plugins_state_path(),
        cfg_dir.join("plugins").join("state.toml")
    );
    assert_eq!(
        installed.plugins_module_config_dir(),
        cfg_dir.join("plugins").join("config")
    );

    installed.init_dirs().expect("init installed dirs");
    assert!(installed.plugins_config_dir().is_dir());
    assert!(installed.plugins_module_config_dir().is_dir());
    assert!(installed.plugins_modules_dir().is_dir());
}

#[test]
fn plugin_trust_and_state_roundtrip_and_raw_module_config() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws"));
    store.init_dirs().expect("init_dirs");

    // Defaults when absent
    let default_trust = store.load_plugin_trust().expect("default trust");
    assert_eq!(default_trust.schema_version, CONFIG_SCHEMA_VERSION);
    assert!(default_trust.use_builtin_keys);
    assert_eq!(default_trust.trusted_pubkeys, Vec::<String>::new());

    let default_state = store.load_plugin_state().expect("default state");
    assert_eq!(default_state.schema_version, CONFIG_SCHEMA_VERSION);
    assert_eq!(default_state.enabled, Vec::<String>::new());
    assert!(default_state.isolation_overrides.is_empty());
    assert_eq!(default_state.disabled_extractors, Vec::<String>::new());
    assert!(default_state.extractor_tier_overrides.is_empty());

    // Valid roundtrip
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let trust = PluginTrustConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        use_builtin_keys: false,
        trusted_pubkeys: vec![pk_hex],
    };
    store.save_plugin_trust(&trust).expect("save plugin trust");
    assert_eq!(store.load_plugin_trust().expect("reload trust"), trust);

    let mut isolation_overrides = BTreeMap::new();
    isolation_overrides.insert(
        String::from("ads-extractor-pdfium"),
        IsolationOverride::OutOfProcess,
    );
    let mut tier_overrides = BTreeMap::new();
    tier_overrides.insert(
        String::from("ads-extractor-pdfium"),
        ExtractorTierSetting::BuiltinFast,
    );
    let state = PluginStateConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        enabled: vec![
            String::from("ads-extractor-pdfium"),
            String::from("ads-exporter-parquet"),
        ],
        isolation_overrides,
        disabled_extractors: vec![String::from("builtin.pdf.fast")],
        extractor_tier_overrides: tier_overrides,
    };
    store.save_plugin_state(&state).expect("save plugin state");
    assert_eq!(store.load_plugin_state().expect("reload state"), state);

    // Raw module config
    assert_eq!(
        store
            .load_plugin_config_raw("ads-extractor-sqlite")
            .expect("absent config"),
        None
    );
    let raw_toml = "max_rows = 1000\nread_only = true\n";
    store
        .save_plugin_config_raw("ads-extractor-sqlite", raw_toml)
        .expect("save raw config");
    assert_eq!(
        store
            .load_plugin_config_raw("ads-extractor-sqlite")
            .expect("load raw config")
            .as_deref(),
        Some(raw_toml)
    );
    assert!(matches!(
        store.save_plugin_config_raw("../bad", raw_toml),
        Err(ConfigError::InvalidId { .. })
    ));
}

#[test]
fn plugin_configs_reject_invalid_toml_unknown_fields_and_invalid_enums() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws"));
    store.init_dirs().expect("init_dirs");

    // Invalid pubkey hex
    let bad_trust = PluginTrustConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        use_builtin_keys: true,
        trusted_pubkeys: vec![String::from("not-a-64-hex-key")],
    };
    assert!(matches!(
        store.save_plugin_trust(&bad_trust),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Unknown field in trust.toml
    fs::write(
        store.paths().plugins_trust_path(),
        "schema_version = 1\nuse_builtin_keys = true\nunknown_key = 123\n",
    )
    .expect("write bad trust.toml");
    assert!(matches!(
        store.load_plugin_trust(),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Invalid TOML syntax in trust.toml
    fs::write(
        store.paths().plugins_trust_path(),
        "schema_version = [unclosed",
    )
    .expect("write syntax error trust.toml");
    assert!(matches!(
        store.load_plugin_trust(),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Invalid enum value for extractor_tier_overrides
    fs::write(
        store.paths().plugins_state_path(),
        "schema_version = 1\n[extractor_tier_overrides]\nfoo = \"bogus_tier\"\n",
    )
    .expect("write bad tier");
    assert!(matches!(
        store.load_plugin_state(),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Invalid enum value for isolation_overrides
    fs::write(
        store.paths().plugins_state_path(),
        "schema_version = 1\n[isolation_overrides]\nfoo = \"kernel_mode\"\n",
    )
    .expect("write bad isolation");
    assert!(matches!(
        store.load_plugin_state(),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Unknown field in state.toml
    fs::write(
        store.paths().plugins_state_path(),
        "schema_version = 1\nextra_unknown = true\n",
    )
    .expect("write unknown field state.toml");
    assert!(matches!(
        store.load_plugin_state(),
        Err(ConfigError::InvalidConfig { .. })
    ));

    // Invalid raw module config TOML
    assert!(matches!(
        store.save_plugin_config_raw("ads-extractor-sqlite", "not valid = [toml"),
        Err(ConfigError::InvalidConfig { .. })
    ));
}
