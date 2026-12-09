use std::collections::BTreeMap;

use ads_plugin::{
    ConfigSchema, PluginAbi, PluginError, PluginKind, PluginLocales, PluginManifest, UiWidget,
};
use semver::Version;

fn sample_connector_manifest(abi: &str, requires_core: &str) -> String {
    format!(
        r#"
id = "postgres-connector"
version = "1.2.3"
kind = "connector"
abi = "{abi}"
license = "Apache-2.0"
requires_core = "{requires_core}"
capabilities = ["jdbc-scan", "tls"]
description = "PostgreSQL connector"
"#
    )
}

fn sample_exporter_manifest(abi: &str, requires_core: &str) -> String {
    format!(
        r#"
id = "parquet-exporter"
version = "0.5.0"
kind = "exporter"
abi = "{abi}"
license = "Apache-2.0"
requires_core = "{requires_core}"
capabilities = ["parquet"]
"#
    )
}

fn sample_config_schema_json() -> &'static str {
    r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["host", "port", "password"],
        "properties": {
            "host": {
                "type": "string",
                "minLength": 1,
                "x-ads-widget": "text",
                "x-ads-i18n-key": "cfg-host"
            },
            "port": {
                "type": "integer",
                "minimum": 1,
                "maximum": 65535,
                "default": 5432,
                "x-ads-widget": "integer",
                "x-ads-i18n-key": "cfg-port"
            },
            "password": {
                "type": "string",
                "x-ads-widget": "secret",
                "x-ads-i18n-key": "cfg-password"
            }
        }
    }"#
}

fn sample_locales() -> PluginLocales {
    let mut map = BTreeMap::new();
    map.insert(
        "en".to_owned(),
        "cfg-host = Host\ncfg-port = Port\n    .description = TCP port\ncfg-password = Password\n"
            .to_owned(),
    );
    map.insert(
        "ru".to_owned(),
        "cfg-host = Хост\ncfg-port = Порт\n    .description = TCP-порт\ncfg-password = Пароль\n"
            .to_owned(),
    );
    PluginLocales::from_ftl_map(map).expect("valid ftl map")
}

#[test]
fn valid_connector_and_exporter_config_and_ui_descriptors() {
    let host_v1 = Version::new(1, 0, 0);
    let conn = PluginManifest::from_toml_str(
        &sample_connector_manifest("native-c-abi", ">=1.0.0, <2.0.0"),
        &host_v1,
    )
    .expect("connector manifest should validate");
    assert_eq!(conn.kind, PluginKind::Connector);
    assert_eq!(conn.abi, PluginAbi::NativeCAbi);

    let exp = PluginManifest::from_toml_str(
        &sample_exporter_manifest("native-c-abi", ">=1.0.0, <2.0.0"),
        &host_v1,
    )
    .expect("exporter manifest should validate");
    assert_eq!(exp.kind, PluginKind::Exporter);
    assert_eq!(exp.abi, PluginAbi::NativeCAbi);

    let schema = ConfigSchema::from_json_str(sample_config_schema_json()).expect("valid schema");
    let valid_cfg = r#"{"host": "db.local", "port": 5432, "password": "s3cr3t"}"#;
    schema
        .validate_json_str(valid_cfg)
        .expect("port 5432 valid");

    let invalid_cfg = r#"{"host": "db.local", "port": 99999, "password": "s3cr3t"}"#;
    let err = schema
        .validate_json_str(invalid_cfg)
        .expect_err("port 99999 must fail maximum constraint");
    assert!(
        matches!(err, PluginError::ConfigValidationFailed(_)),
        "expected ConfigValidationFailed, got {err:?}"
    );

    let locales = sample_locales();
    let ru_fields = schema
        .ui_descriptors(Some(&locales), "ru")
        .expect("ru ui descriptors");
    assert_eq!(ru_fields.len(), 3);

    let port = ru_fields.iter().find(|f| f.key == "port").unwrap();
    assert_eq!(port.label, "Порт");
    assert_eq!(port.description.as_deref(), Some("TCP-порт"));
    assert_eq!(port.minimum, Some(1.0));
    assert_eq!(port.maximum, Some(65535.0));
    assert!(port.required);
    assert_eq!(port.widget, UiWidget::Integer);

    let password = ru_fields.iter().find(|f| f.key == "password").unwrap();
    assert_eq!(password.widget, UiWidget::Secret);
    assert_eq!(password.label, "Пароль");
    assert!(password.required);

    let en_fields = schema
        .ui_descriptors(Some(&locales), "fr")
        .expect("fallback to en");
    let password_en = en_fields.iter().find(|f| f.key == "password").unwrap();
    assert_eq!(password_en.label, "Password");
}

#[test]
fn exporter_and_connector_and_engine_reject_wasm_wit() {
    let host_v1 = Version::new(1, 0, 0);

    for (kind, toml) in [
        (
            PluginKind::Exporter,
            sample_exporter_manifest("wasm-wit", ">=1.0.0"),
        ),
        (
            PluginKind::Connector,
            sample_connector_manifest("wasm-wit", ">=1.0.0"),
        ),
        (
            PluginKind::Engine,
            r#"
id = "vectorscan-engine"
version = "1.0.0"
kind = "engine"
abi = "wasm-wit"
license = "BSD-3-Clause"
requires_core = ">=1.0.0"
capabilities = ["simd"]
"#
            .to_owned(),
        ),
    ] {
        let err = PluginManifest::from_toml_str(&toml, &host_v1)
            .expect_err("wasm-wit must be rejected for engine/connector/exporter");
        assert!(
            matches!(
                err,
                PluginError::IncompatibleAbiForKind {
                    kind: k,
                    abi: PluginAbi::WasmWit
                } if k == kind
            ),
            "expected IncompatibleAbiForKind for {kind:?}, got {err:?}"
        );
    }
}

#[test]
fn all_six_kinds_and_two_abis_are_supported() {
    let host_v1 = Version::new(1, 0, 0);
    for (kind_str, expected_kind, abi_str, expected_abi) in [
        (
            "validator",
            PluginKind::Validator,
            "wasm-wit",
            PluginAbi::WasmWit,
        ),
        (
            "analyzer",
            PluginKind::Analyzer,
            "wasm-wit",
            PluginAbi::WasmWit,
        ),
        (
            "extractor",
            PluginKind::Extractor,
            "wasm-wit",
            PluginAbi::WasmWit,
        ),
        (
            "engine",
            PluginKind::Engine,
            "native-c-abi",
            PluginAbi::NativeCAbi,
        ),
        (
            "connector",
            PluginKind::Connector,
            "native-c-abi",
            PluginAbi::NativeCAbi,
        ),
        (
            "exporter",
            PluginKind::Exporter,
            "native-c-abi",
            PluginAbi::NativeCAbi,
        ),
    ] {
        let toml = format!(
            r#"
id = "mod-{kind_str}"
version = "1.0.0"
kind = "{kind_str}"
abi = "{abi_str}"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["cap"]
"#
        );
        let parsed = PluginManifest::from_toml_str(&toml, &host_v1).expect("manifest valid");
        assert_eq!(parsed.kind, expected_kind);
        assert_eq!(parsed.abi, expected_abi);
    }
}

#[test]
fn rejects_incompatible_core_version_before_loading() {
    let host_v1 = Version::new(1, 0, 0);
    let toml = sample_connector_manifest("native-c-abi", ">=2.0.0, <3.0.0");
    let err = PluginManifest::from_toml_str(&toml, &host_v1)
        .expect_err("requires_core >=2.0.0, <3.0.0 must fail on host 1.0.0");
    assert!(
        matches!(err, PluginError::IncompatibleCoreVersion { .. }),
        "expected IncompatibleCoreVersion, got {err:?}"
    );
}

#[test]
fn loads_ftl_from_dir_and_rejects_invalid_manifest_or_schema_widget() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(tmp.path().join("en.ftl"), "cfg-token = API Token\n").expect("write en.ftl");
    std::fs::write(tmp.path().join("ru.ftl"), "cfg-token = Токен API\n").expect("write ru.ftl");

    let locales = PluginLocales::from_dir(tmp.path()).expect("load locales from dir");
    assert_eq!(locales.locales(), vec!["en", "ru"]);
    assert_eq!(
        locales.localize("ru", "cfg-token").as_deref(),
        Some("Токен API")
    );

    let bad_manifest = r#"
id = ""
version = "1.0.0"
kind = "validator"
abi = "wasm-wit"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = []
"#;
    assert!(matches!(
        PluginManifest::from_toml_str(bad_manifest, &Version::new(1, 0, 0)),
        Err(PluginError::InvalidManifest(_))
    ));

    let bad_widget_schema = r#"{
        "type": "object",
        "properties": {
            "x": { "type": "string", "x-ads-widget": "nonexistent" }
        }
    }"#;
    assert!(matches!(
        ConfigSchema::from_json_str(bad_widget_schema),
        Err(PluginError::InvalidConfigSchema(_))
    ));

    let bool_prop_schema = r#"{
        "type": "object",
        "properties": {
            "x": true
        }
    }"#;
    assert!(matches!(
        ConfigSchema::from_json_str(bool_prop_schema),
        Err(PluginError::InvalidConfigSchema(_))
    ));
}
