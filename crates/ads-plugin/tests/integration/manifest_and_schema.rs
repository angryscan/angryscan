use std::collections::{BTreeMap, BTreeSet};

use ads_plugin::{
    AnalyzerManifestMetadata, BundleError, ConfigSchema, EngineManifestMetadata,
    ExtractorManifestMetadata, PluginAbi, PluginError, PluginIsolation, PluginKind, PluginLocales,
    PluginManifest, UiWidget,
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

#[test]
fn ui_widget_is_secret_matches_secret_and_password_only() {
    assert!(UiWidget::Secret.is_secret());
    assert!(UiWidget::Password.is_secret());
    for widget in [
        UiWidget::Text,
        UiWidget::Number,
        UiWidget::Integer,
        UiWidget::Boolean,
        UiWidget::Toggle,
        UiWidget::Select,
        UiWidget::Textarea,
        UiWidget::File,
        UiWidget::Directory,
    ] {
        assert!(!widget.is_secret(), "unexpected is_secret for {widget:?}");
    }
}

#[test]
fn secret_field_paths_collects_flat_and_nested_secrets_only() {
    let schema = ConfigSchema::from_value(serde_json::json!({
        "type": "object",
        "properties": {
            "host": { "type": "string", "x-ads-widget": "text" },
            "password": { "type": "string", "x-ads-widget": "secret" },
            "meta.info": { "type": "string", "x-ads-widget": "text" },
            "auth": {
                "type": "object",
                "properties": {
                    "user": { "type": "string", "x-ads-widget": "text" },
                    "token": { "type": "string", "x-ads-widget": "secret" }
                }
            },
            "proxy": {
                "type": "object",
                "properties": {
                    "enabled": { "type": "boolean", "x-ads-widget": "toggle" },
                    "credentials": {
                        "type": "object",
                        "properties": {
                            "scheme": { "type": "string" },
                            "pass": { "type": "string", "x-ads-widget": "password" }
                        }
                    }
                }
            }
        }
    }))
    .expect("valid schema");

    let paths = schema.secret_field_paths().expect("secret paths");
    assert_eq!(
        paths,
        BTreeSet::from([
            String::from("password"),
            String::from("auth.token"),
            String::from("proxy.credentials.pass"),
        ])
    );
}

#[test]
fn secret_field_paths_rejects_dots_and_empty_segments_on_secret_paths() {
    let invalid_cases = [
        (
            "leaf with dot",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "a.b": { "type": "string", "x-ads-widget": "secret" }
                }
            }),
        ),
        (
            "ancestor with dot",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "auth.v1": {
                        "type": "object",
                        "properties": {
                            "token": { "type": "string", "x-ads-widget": "password" }
                        }
                    }
                }
            }),
        ),
        (
            "root empty key secret",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "": { "type": "string", "x-ads-widget": "password" }
                }
            }),
        ),
        (
            "empty ancestor key",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "": {
                        "type": "object",
                        "properties": {
                            "token": { "type": "string", "x-ads-widget": "secret" }
                        }
                    }
                }
            }),
        ),
        (
            "nested empty leaf key",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "auth": {
                        "type": "object",
                        "properties": {
                            "": { "type": "string", "x-ads-widget": "secret" }
                        }
                    }
                }
            }),
        ),
    ];

    for (label, raw) in invalid_cases {
        let schema = ConfigSchema::from_value(raw).expect("schema compiles");
        let err = schema
            .secret_field_paths()
            .expect_err(&format!("{label} must be rejected"));
        assert!(
            matches!(err, PluginError::InvalidConfigSchema(_)),
            "{label}: expected InvalidConfigSchema, got {err:?}"
        );
    }

    // Non-secret properties with `.` or `""` must not fail when no secret lies underneath.
    let non_secret_dotted = ConfigSchema::from_value(serde_json::json!({
        "type": "object",
        "properties": {
            "meta.info": { "type": "string", "x-ads-widget": "text" },
            "": { "type": "string" },
            "dotted.group": {
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "": { "type": "integer", "x-ads-widget": "integer" }
                }
            }
        }
    }))
    .expect("valid non-secret schema");
    assert!(
        non_secret_dotted
            .secret_field_paths()
            .expect("non-secret dotted properties allowed")
            .is_empty()
    );
}

#[test]
fn config_schema_rejects_invalid_nested_ui_hints() {
    let invalid_schemas = [
        (
            "unknown nested x-ads-widget",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "auth": {
                        "type": "object",
                        "properties": {
                            "token": { "type": "string", "x-ads-widget": "bad_widget" }
                        }
                    }
                }
            }),
        ),
        (
            "non-string nested x-ads-widget",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "auth": {
                        "type": "object",
                        "properties": {
                            "token": { "type": "string", "x-ads-widget": 42 }
                        }
                    }
                }
            }),
        ),
        (
            "empty nested x-ads-i18n-key",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "auth": {
                        "type": "object",
                        "properties": {
                            "token": {
                                "type": "string",
                                "x-ads-widget": "secret",
                                "x-ads-i18n-key": ""
                            }
                        }
                    }
                }
            }),
        ),
        (
            "non-string nested x-ads-i18n-key",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "auth": {
                        "type": "object",
                        "properties": {
                            "token": { "type": "string", "x-ads-i18n-key": 123 }
                        }
                    }
                }
            }),
        ),
        (
            "non-object nested properties",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "auth": {
                        "type": "object",
                        "properties": "not-an-object"
                    }
                }
            }),
        ),
    ];

    for (label, raw) in invalid_schemas {
        let err = ConfigSchema::from_value(raw).expect_err(&format!("{label} must fail"));
        assert!(
            matches!(err, PluginError::InvalidConfigSchema(_)),
            "{label}: expected InvalidConfigSchema, got {err:?}"
        );
    }
}

#[test]
fn manifest_from_toml_unchecked_core_validates_nested_config_schema() {
    let manifest_with_nested_schema = |token_hints: &str| {
        format!(
            r#"
id = "postgres-connector"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["tls"]

[config_schema]
type = "object"

[config_schema.properties.auth]
type = "object"

[config_schema.properties.auth.properties.token]
type = "string"
{token_hints}
"#
        )
    };

    PluginManifest::from_toml_unchecked_core(&manifest_with_nested_schema(
        "x-ads-widget = \"secret\"\nx-ads-i18n-key = \"cfg-auth-token\"",
    ))
    .expect("manifest with valid nested config_schema should pass");

    assert!(matches!(
        PluginManifest::from_toml_unchecked_core(&manifest_with_nested_schema(
            "x-ads-widget = \"bad_widget\"",
        )),
        Err(PluginError::InvalidConfigSchema(_))
    ));

    assert!(matches!(
        PluginManifest::from_toml_unchecked_core(&manifest_with_nested_schema(
            "x-ads-widget = \"password\"\nx-ads-i18n-key = \"\"",
        )),
        Err(PluginError::InvalidConfigSchema(_))
    ));
}

#[test]
fn manifest_validates_isolation_and_extractor_metadata() {
    let host_v1 = Version::new(1, 0, 0);

    let pdfium_toml = r#"
id = "ads-extractor-pdfium"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0, <2.0.0"
capabilities = ["pdf", "reveal"]
isolation = "out-of-process"

[extractor]
format_name = "pdf"
additional_formats = ["pdfa"]
supported_formats = ["pdf", "pdfa"]
extensions = ["pdf"]
mime_types = ["application/pdf"]
priority = 90
is_container = false
supports_fast_scan = true
supports_structured_records = false
supports_random_access_striping = false
requires_random_access = true
supports_reveal_resolve = true
"#;
    let parsed = PluginManifest::from_toml_str(pdfium_toml, &host_v1)
        .expect("valid v1.2 extractor manifest must pass");
    assert_eq!(parsed.isolation, PluginIsolation::OutOfProcess);
    let expected_meta = ExtractorManifestMetadata {
        format_name: String::from("pdf"),
        additional_formats: vec![String::from("pdfa")],
        supported_formats: vec![String::from("pdf"), String::from("pdfa")],
        extensions: vec![String::from("pdf")],
        mime_types: vec![String::from("application/pdf")],
        priority: Some(90),
        is_container: false,
        supports_fast_scan: true,
        supports_structured_records: false,
        supports_random_access_striping: false,
        requires_random_access: true,
        supports_reveal_resolve: true,
        supports_ocr: false,
        lazy_init: false,
        max_oop_workers: None,
        frame_deadline_ms: None,
        init_deadline_ms: None,
    };
    assert_eq!(parsed.extractor, Some(expected_meta));

    // Omitting isolation and [extractor] preserves backwards-compatible defaults.
    let minimal_toml = r#"
id = "simple-validator"
version = "1.0.0"
kind = "validator"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["custom"]
"#;
    let minimal = PluginManifest::from_toml_str(minimal_toml, &host_v1)
        .expect("minimal manifest without isolation/[extractor] must pass");
    assert_eq!(minimal.isolation, PluginIsolation::Auto);
    assert_eq!(minimal.extractor, None);

    // Invalid isolation must be rejected by module.schema.json & parser.
    let bad_isolation_toml = r#"
id = "bad-isolation"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["pdf"]
isolation = "in-process-unsafe"
"#;
    let err = PluginManifest::from_toml_str(bad_isolation_toml, &host_v1)
        .expect_err("invalid isolation must be rejected");
    assert!(matches!(err, PluginError::InvalidManifest(_)));
}

#[test]
#[allow(clippy::too_many_lines)]
fn manifest_validates_analyzer_metadata_and_rejects_invalid_or_non_analyzer_kind() {
    let host_v1 = Version::new(1, 0, 0);

    // Valid full [analyzer] manifest.
    let valid_toml = r#"
id = "ads-analyzer-onnx-ner"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0, <2.0.0"
capabilities = ["ner", "ru", "en"]
isolation = "auto"

[analyzer]
target_detectors = ["ru.full_name", "us.full_name"]
max_batch_chunks = 16
max_chunk_bytes = 65536
supports_field_names = true
estimated_rss_mib = 320
ort_abi_version = "1.20"
"#;
    let parsed = PluginManifest::from_toml_str(valid_toml, &host_v1)
        .expect("valid analyzer manifest must pass");
    assert_eq!(
        parsed.analyzer,
        Some(AnalyzerManifestMetadata {
            target_detectors: vec![String::from("ru.full_name"), String::from("us.full_name")],
            max_batch_chunks: 16,
            max_chunk_bytes: 65536,
            supports_field_names: true,
            estimated_rss_mib: Some(320),
            ort_abi_version: Some(String::from("1.20")),
        })
    );

    // Defaults when optional fields in [analyzer] are omitted.
    let defaults_toml = r#"
id = "ads-analyzer-minimal"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ner"]

[analyzer]
target_detectors = ["ru.full_name"]
"#;
    let defaults_parsed = PluginManifest::from_toml_str(defaults_toml, &host_v1)
        .expect("minimal [analyzer] manifest must use defaults");
    assert_eq!(
        defaults_parsed.analyzer,
        Some(AnalyzerManifestMetadata {
            target_detectors: vec![String::from("ru.full_name")],
            max_batch_chunks: 16,
            max_chunk_bytes: 65536,
            supports_field_names: true,
            estimated_rss_mib: None,
            ort_abi_version: None,
        })
    );

    // Invalid cases: empty target_detectors, empty element, max_batch_chunks=0,
    // max_chunk_bytes=512, estimated_rss_mib=0, [analyzer] on kind="extractor".
    let invalid_cases = [
        (
            "empty target_detectors",
            r#"
id = "bad-empty-targets"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ner"]

[analyzer]
target_detectors = []
"#,
        ),
        (
            "empty detector key string",
            r#"
id = "bad-empty-key"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ner"]

[analyzer]
target_detectors = [""]
"#,
        ),
        (
            "max_batch_chunks = 0",
            r#"
id = "bad-batch-chunks"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ner"]

[analyzer]
target_detectors = ["ru.full_name"]
max_batch_chunks = 0
"#,
        ),
        (
            "max_chunk_bytes = 512",
            r#"
id = "bad-chunk-bytes"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ner"]

[analyzer]
target_detectors = ["ru.full_name"]
max_chunk_bytes = 512
"#,
        ),
        (
            "estimated_rss_mib = 0",
            r#"
id = "bad-rss"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ner"]

[analyzer]
target_detectors = ["ru.full_name"]
estimated_rss_mib = 0
"#,
        ),
        (
            "[analyzer] on kind = extractor",
            r#"
id = "bad-kind-extractor"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["pdf"]

[analyzer]
target_detectors = ["ru.full_name"]
"#,
        ),
    ];

    for (label, toml_str) in invalid_cases {
        let err = PluginManifest::from_toml_str(toml_str, &host_v1)
            .expect_err(&format!("invalid manifest ({label}) must be rejected"));
        assert!(
            matches!(err, PluginError::InvalidManifest(_)),
            "expected InvalidManifest for {label}, got {err:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn manifest_validates_engine_metadata_and_rejects_invalid_or_non_engine_kind() {
    let host_v1 = Version::new(1, 0, 0);

    // Valid full [engine] manifest.
    let valid_toml = r#"
id = "ads-engine-vectorscan"
version = "1.0.0"
kind = "engine"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0, <2.0.0"
capabilities = ["vectorscan", "som-leftmost"]
isolation = "auto"

[engine]
dialect = "vectorscan"
supports_utf8 = true
supports_som_leftmost = false
min_cpu_features = ["sse4.2", "avx2"]
estimated_db_mib = 12
"#;
    let parsed = PluginManifest::from_toml_str(valid_toml, &host_v1)
        .expect("valid engine manifest must pass");
    assert_eq!(
        parsed.engine,
        Some(EngineManifestMetadata {
            dialect: String::from("vectorscan"),
            supports_utf8: true,
            supports_som_leftmost: false,
            min_cpu_features: vec![String::from("sse4.2"), String::from("avx2")],
            estimated_db_mib: Some(12),
        })
    );

    // Defaults when optional fields in [engine] are omitted.
    let defaults_toml = r#"
id = "ads-engine-minimal"
version = "1.0.0"
kind = "engine"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["vectorscan"]

[engine]
dialect = "vectorscan"
"#;
    let defaults_parsed = PluginManifest::from_toml_str(defaults_toml, &host_v1)
        .expect("minimal [engine] manifest must use defaults");
    assert_eq!(
        defaults_parsed.engine,
        Some(EngineManifestMetadata {
            dialect: String::from("vectorscan"),
            supports_utf8: true,
            supports_som_leftmost: true,
            min_cpu_features: Vec::new(),
            estimated_db_mib: None,
        })
    );

    // Invalid cases: pcre2 dialect, unknown dialect, empty dialect, estimated_db_mib=0,
    // unknown field, [engine] on kind != "engine".
    let invalid_cases = [
        (
            "pcre2 dialect",
            r#"
id = "bad-engine-pcre2"
version = "1.0.0"
kind = "engine"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["regex"]

[engine]
dialect = "pcre2"
"#,
        ),
        (
            "unknown dialect",
            r#"
id = "bad-engine-unknown"
version = "1.0.0"
kind = "engine"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["regex"]

[engine]
dialect = "re2"
"#,
        ),
        (
            "empty dialect",
            r#"
id = "bad-engine-empty-dialect"
version = "1.0.0"
kind = "engine"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["regex"]

[engine]
dialect = ""
"#,
        ),
        (
            "estimated_db_mib = 0",
            r#"
id = "bad-engine-zero-db"
version = "1.0.0"
kind = "engine"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["vectorscan"]

[engine]
dialect = "vectorscan"
estimated_db_mib = 0
"#,
        ),
        (
            "empty min_cpu_features element",
            r#"
id = "bad-engine-empty-cpu"
version = "1.0.0"
kind = "engine"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["vectorscan"]

[engine]
dialect = "vectorscan"
min_cpu_features = [""]
"#,
        ),
        (
            "[engine] on kind = validator",
            r#"
id = "bad-engine-on-validator"
version = "1.0.0"
kind = "validator"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["validate"]

[engine]
dialect = "vectorscan"
"#,
        ),
        (
            "[engine] on kind = analyzer",
            r#"
id = "bad-engine-on-analyzer"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ner"]

[engine]
dialect = "vectorscan"
"#,
        ),
    ];

    for (label, toml_str) in invalid_cases {
        let err = PluginManifest::from_toml_str(toml_str, &host_v1)
            .expect_err(&format!("invalid manifest ({label}) must be rejected"));
        assert!(
            matches!(err, PluginError::InvalidManifest(_)),
            "expected InvalidManifest for {label}, got {err:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn manifest_connector_metadata_validation_and_defaults() {
    use ads_plugin::{ConnectorCategory, ConnectorManifestMetadata};

    let host_v1 = Version::parse("1.0.0").unwrap();

    // Full file_object connector with write-back enabled.
    let valid_file_obj = r#"
id = "ads-connector-s3"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["s3", "write_back"]

[connector]
category = "file_object"
uri_schemes = ["s3", "s3a"]
supports_write_back = true
supports_cursor_resume = true
supports_random_access = true
supports_test_connection = true
"#;
    let parsed = PluginManifest::from_toml_str(valid_file_obj, &host_v1)
        .expect("valid file_object connector manifest must pass");
    assert_eq!(
        parsed.connector,
        Some(ConnectorManifestMetadata {
            category: ConnectorCategory::FileObject,
            uri_schemes: vec![String::from("s3"), String::from("s3a")],
            supports_write_back: true,
            supports_cursor_resume: true,
            supports_random_access: true,
            supports_test_connection: true,
        })
    );

    // Minimal tabular connector uses defaults (supports_write_back=false, supports_test_connection=true).
    let minimal_tabular = r#"
id = "ads-connector-postgres"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["postgres"]

[connector]
category = "tabular"
uri_schemes = ["postgres", "postgresql"]
"#;
    let parsed_tab = PluginManifest::from_toml_str(minimal_tabular, &host_v1)
        .expect("minimal tabular connector manifest must use defaults");
    assert_eq!(
        parsed_tab.connector,
        Some(ConnectorManifestMetadata {
            category: ConnectorCategory::Tabular,
            uri_schemes: vec![String::from("postgres"), String::from("postgresql")],
            supports_write_back: false,
            supports_cursor_resume: false,
            supports_random_access: false,
            supports_test_connection: true,
        })
    );

    let invalid_cases = [
        (
            "tabular + supports_write_back = true",
            r#"
id = "bad-tabular-wb"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["postgres"]

[connector]
category = "tabular"
uri_schemes = ["postgres"]
supports_write_back = true
"#,
        ),
        (
            "[connector] on kind = extractor",
            r#"
id = "bad-conn-on-extractor"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["pdf"]

[connector]
category = "file_object"
uri_schemes = ["s3"]
"#,
        ),
        (
            "empty uri_schemes",
            r#"
id = "bad-empty-schemes"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["s3"]

[connector]
category = "file_object"
uri_schemes = []
"#,
        ),
        (
            "empty string in uri_schemes",
            r#"
id = "bad-blank-scheme"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["s3"]

[connector]
category = "file_object"
uri_schemes = [""]
"#,
        ),
        (
            "whitespace-only string in uri_schemes",
            r#"
id = "bad-ws-scheme"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["s3"]

[connector]
category = "file_object"
uri_schemes = ["   "]
"#,
        ),
        (
            "duplicate uri_schemes",
            r#"
id = "bad-dup-schemes"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["s3"]

[connector]
category = "file_object"
uri_schemes = ["s3", "s3"]
"#,
        ),
        (
            "case-insensitive duplicate uri_schemes",
            r#"
id = "bad-case-dup-schemes"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["s3"]

[connector]
category = "file_object"
uri_schemes = ["s3", "S3"]
"#,
        ),
        (
            "unknown category",
            r#"
id = "bad-category"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["s3"]

[connector]
category = "stream"
uri_schemes = ["kafka"]
"#,
        ),
    ];

    for (label, toml_str) in invalid_cases {
        let err = PluginManifest::from_toml_str(toml_str, &host_v1)
            .expect_err(&format!("invalid manifest ({label}) must be rejected"));
        assert!(
            matches!(err, PluginError::InvalidManifest(_)),
            "expected InvalidManifest for {label}, got {err:?}"
        );
    }
}

#[test]
fn ui_field_descriptor_serializes_to_json() {
    let schema = ConfigSchema::from_json_str(
        r#"{
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["endpoint", "secret_key"],
            "properties": {
                "endpoint": {
                    "type": "string",
                    "title": "S3 Endpoint",
                    "description": "Endpoint URL",
                    "minLength": 1,
                    "x-ads-widget": "text"
                },
                "secret_key": {
                    "type": "string",
                    "title": "Secret Key",
                    "x-ads-widget": "secret"
                }
            }
        }"#,
    )
    .expect("schema must compile");

    let fields = schema
        .ui_descriptors(None, "en")
        .expect("ui_descriptors must succeed");
    let json = serde_json::to_value(&fields).expect("UiFieldDescriptor must serialize to JSON");
    let arr = json
        .as_array()
        .expect("serialized descriptors must be array");
    assert_eq!(arr.len(), 2);

    let endpoint = arr
        .iter()
        .find(|v| v["key"] == "endpoint")
        .expect("endpoint field");
    assert_eq!(endpoint["widget"], "text");
    assert_eq!(endpoint["explicit_widget"], "text");
    assert_eq!(endpoint["required"], true);
    assert_eq!(endpoint["min_length"], 1);
    assert_eq!(endpoint["label"], "S3 Endpoint");
    assert_eq!(endpoint["description"], "Endpoint URL");

    let secret = arr
        .iter()
        .find(|v| v["key"] == "secret_key")
        .expect("secret_key field");
    assert_eq!(secret["widget"], "secret");
    assert_eq!(secret["required"], true);
}

#[test]
#[allow(clippy::too_many_lines)]
fn manifest_validates_extractor_ocr_and_oop_metadata_and_rejects_invalid_values() {
    let host_v1 = Version::new(1, 0, 0);
    let schema_json: serde_json::Value =
        serde_json::from_str(include_str!("../../../../spec/schema/module.schema.json"))
            .expect("module.schema.json must parse");
    let schema_validator =
        jsonschema::draft202012::new(&schema_json).expect("module.schema.json must compile");

    let valid_ocr_toml = r#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0, <2.0.0"
capabilities = ["ocr", "pdf", "image"]
isolation = "out-of-process"

[extractor]
format_name = "image"
additional_formats = ["pdf"]
supported_formats = ["image", "pdf"]
extensions = ["png", "jpg", "jpeg", "tiff", "pdf"]
mime_types = ["image/png", "image/jpeg", "image/tiff", "application/pdf"]
priority = 200
is_container = false
supports_fast_scan = false
supports_structured_records = false
supports_random_access_striping = false
requires_random_access = false
supports_reveal_resolve = false
supports_ocr = true
lazy_init = true
max_oop_workers = 1
frame_deadline_ms = 30000
init_deadline_ms = 30000
"#;

    let valid_json =
        serde_json::to_value(toml::from_str::<toml::Value>(valid_ocr_toml).expect("valid TOML"))
            .expect("JSON conversion");
    assert!(
        schema_validator.is_valid(&valid_json),
        "valid OCR extractor manifest must satisfy module.schema.json"
    );

    let parsed = PluginManifest::from_toml_str(valid_ocr_toml, &host_v1)
        .expect("valid OCR extractor manifest must parse");
    let ext = parsed.extractor.expect("extractor metadata must exist");
    assert!(ext.supports_ocr);
    assert!(ext.lazy_init);
    assert_eq!(ext.max_oop_workers, Some(1));
    assert_eq!(ext.frame_deadline_ms, Some(30_000));
    assert_eq!(ext.init_deadline_ms, Some(30_000));

    let invalid_cases = [
        (
            "max_oop_workers = 0",
            r#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ocr"]

[extractor]
format_name = "image"
max_oop_workers = 0
"#,
        ),
        (
            "max_oop_workers = 65",
            r#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ocr"]

[extractor]
format_name = "image"
max_oop_workers = 65
"#,
        ),
        (
            "frame_deadline_ms = 999",
            r#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ocr"]

[extractor]
format_name = "image"
frame_deadline_ms = 999
"#,
        ),
        (
            "frame_deadline_ms = 300001",
            r#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ocr"]

[extractor]
format_name = "image"
frame_deadline_ms = 300001
"#,
        ),
        (
            "init_deadline_ms = 999",
            r#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ocr"]

[extractor]
format_name = "image"
init_deadline_ms = 999
"#,
        ),
        (
            "init_deadline_ms = 300001",
            r#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ocr"]

[extractor]
format_name = "image"
init_deadline_ms = 300001
"#,
        ),
        (
            "[extractor] with kind = analyzer",
            r#"
id = "ads-not-extractor"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=1.0.0"
capabilities = ["ner"]

[extractor]
format_name = "image"
"#,
        ),
    ];

    for (label, toml_str) in invalid_cases {
        let json_val = serde_json::to_value(
            toml::from_str::<toml::Value>(toml_str).expect("invalid case must be valid TOML"),
        )
        .expect("JSON conversion");
        assert!(
            !schema_validator.is_valid(&json_val),
            "module.schema.json must reject invalid case: {label}"
        );
        let err = PluginManifest::from_toml_str(toml_str, &host_v1)
            .expect_err(&format!("PluginManifest must reject invalid case: {label}"));
        assert!(
            matches!(err, PluginError::InvalidManifest(_)),
            "expected InvalidManifest for {label}, got {err:?}"
        );
    }
}

#[test]
fn plugin_error_bundle_preserves_typed_bundle_error_display_and_source() {
    let bundle_err = BundleError::ArtifactDigestMismatch {
        filename: String::from("ads-extractor-ocr.so"),
        expected: String::from("aaaa"),
        actual: String::from("bbbb"),
    };
    let plugin_err: PluginError = bundle_err.into();
    assert!(matches!(
        &plugin_err,
        PluginError::Bundle(BundleError::ArtifactDigestMismatch {
            filename,
            expected,
            actual,
        }) if filename == "ads-extractor-ocr.so" && expected == "aaaa" && actual == "bbbb"
    ));
    let display = plugin_err.to_string();
    assert!(
        display.contains("ads-extractor-ocr.so")
            && display.contains("aaaa")
            && display.contains("bbbb"),
        "unexpected Display output: {display}"
    );
    let source =
        std::error::Error::source(&plugin_err).expect("PluginError::Bundle must expose source()");
    assert!(source.to_string().contains("ads-extractor-ocr.so"));
}
