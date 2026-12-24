//! Module manifest (`manifest.toml`), JSON Schema Draft 2020-12 configuration validation,
//! UI field descriptor extraction (`x-ads-widget`), and Fluent `.ftl` localization.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use ads_mem::PoolKind;
use fluent_bundle::FluentResource;
use fluent_bundle::concurrent::FluentBundle;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use unic_langid::LanguageIdentifier;

use crate::error::PluginError;
use crate::native_abi::{
    ADS_PLUGIN_KIND_ANALYZER, ADS_PLUGIN_KIND_CONNECTOR, ADS_PLUGIN_KIND_ENGINE,
    ADS_PLUGIN_KIND_EXPORTER, ADS_PLUGIN_KIND_EXTRACTOR, ADS_PLUGIN_KIND_VALIDATOR,
};
use crate::supervisor::pool_for_kind;

const MODULE_SCHEMA_JSON: &str = include_str!("../../../spec/schema/module.schema.json");

static MODULE_SCHEMA_VALIDATOR: LazyLock<Result<jsonschema::Validator, String>> =
    LazyLock::new(|| {
        let schema_json: Value = serde_json::from_str(MODULE_SCHEMA_JSON)
            .map_err(|e| format!("internal module.schema.json error: {e}"))?;
        jsonschema::draft202012::new(&schema_json)
            .map_err(|e| format!("internal module.schema.json compile error: {e}"))
    });

/// Module role determining `MemoryGovernor` pool assignment and allowed execution ABIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u32)]
pub enum PluginKind {
    /// Custom candidate validator (`ADS_PLUGIN_KIND_VALIDATOR = 1`).
    Validator = ADS_PLUGIN_KIND_VALIDATOR,
    /// Span/chunk analyzer (`ADS_PLUGIN_KIND_ANALYZER = 2`).
    Analyzer = ADS_PLUGIN_KIND_ANALYZER,
    /// Native regex/ML scan engine (`ADS_PLUGIN_KIND_ENGINE = 3`, native-only).
    Engine = ADS_PLUGIN_KIND_ENGINE,
    /// Streaming container/format extractor (`ADS_PLUGIN_KIND_EXTRACTOR = 4`).
    Extractor = ADS_PLUGIN_KIND_EXTRACTOR,
    /// External data source connector (`ADS_PLUGIN_KIND_CONNECTOR = 5`, native-only).
    Connector = ADS_PLUGIN_KIND_CONNECTOR,
    /// External findings/analytics exporter (`ADS_PLUGIN_KIND_EXPORTER = 6`, native-only).
    Exporter = ADS_PLUGIN_KIND_EXPORTER,
}

impl PluginKind {
    /// All six supported module kinds.
    pub const ALL: [Self; 6] = [
        Self::Validator,
        Self::Analyzer,
        Self::Engine,
        Self::Extractor,
        Self::Connector,
        Self::Exporter,
    ];

    /// Canonical lowercase manifest string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Analyzer => "analyzer",
            Self::Engine => "engine",
            Self::Extractor => "extractor",
            Self::Connector => "connector",
            Self::Exporter => "exporter",
        }
    }

    /// Parses a manifest `kind` string.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "validator" => Some(Self::Validator),
            "analyzer" => Some(Self::Analyzer),
            "engine" => Some(Self::Engine),
            "extractor" => Some(Self::Extractor),
            "connector" => Some(Self::Connector),
            "exporter" => Some(Self::Exporter),
            _ => None,
        }
    }

    /// Returns the numeric `ADS_PLUGIN_KIND_*` constant matching `spec/c/ads_plugin.h`.
    #[must_use]
    pub const fn as_c_u32(self) -> u32 {
        self as u32
    }

    /// Converts a numeric `ADS_PLUGIN_KIND_*` constant (`1..=6`) into [`PluginKind`].
    #[must_use]
    pub const fn from_c_u32(value: u32) -> Option<Self> {
        match value {
            ADS_PLUGIN_KIND_VALIDATOR => Some(Self::Validator),
            ADS_PLUGIN_KIND_ANALYZER => Some(Self::Analyzer),
            ADS_PLUGIN_KIND_ENGINE => Some(Self::Engine),
            ADS_PLUGIN_KIND_EXTRACTOR => Some(Self::Extractor),
            ADS_PLUGIN_KIND_CONNECTOR => Some(Self::Connector),
            ADS_PLUGIN_KIND_EXPORTER => Some(Self::Exporter),
            _ => None,
        }
    }

    /// Returns `true` for kinds that require [`PluginAbi::NativeCAbi`] (`engine`, `connector`, `exporter`).
    #[must_use]
    pub const fn requires_native_abi(self) -> bool {
        matches!(self, Self::Engine | Self::Connector | Self::Exporter)
    }

    /// Returns the deterministic [`PoolKind`] in `MemoryGovernor` assigned to this module kind.
    #[must_use]
    pub const fn pool(self) -> PoolKind {
        pool_for_kind(self)
    }
}

/// Execution ABI declared by a plugin manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PluginAbi {
    /// WASM Component Model (`ads:plugin@1.0.0`, `"wasm-wit"`).
    #[serde(rename = "wasm-wit")]
    WasmWit,
    /// Native C11 ABI (`ADS_ABI_V1`, `"native-c-abi"`).
    #[serde(rename = "native-c-abi")]
    NativeCAbi,
}

impl PluginAbi {
    /// Canonical manifest string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WasmWit => "wasm-wit",
            Self::NativeCAbi => "native-c-abi",
        }
    }

    /// Parses a manifest `abi` string.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "wasm-wit" => Some(Self::WasmWit),
            "native-c-abi" => Some(Self::NativeCAbi),
            _ => None,
        }
    }
}

/// Dynamic UI widget hints matching `$defs/uiWidgetKind` in `spec/schema/module.schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UiWidget {
    /// Single-line text input.
    Text,
    /// Password input.
    Password,
    /// Masked secret input (`"x-ads-widget": "secret"`).
    Secret,
    /// Floating-point numeric input.
    Number,
    /// Integer numeric input.
    Integer,
    /// Boolean checkbox.
    Boolean,
    /// Boolean toggle switch.
    Toggle,
    /// Selection dropdown (typically paired with `enum`).
    Select,
    /// Multi-line text input.
    Textarea,
    /// File path picker.
    File,
    /// Directory path picker.
    Directory,
}

impl UiWidget {
    /// Parses a `"x-ads-widget"` string value.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "text" => Some(Self::Text),
            "password" => Some(Self::Password),
            "secret" => Some(Self::Secret),
            "number" => Some(Self::Number),
            "integer" => Some(Self::Integer),
            "boolean" => Some(Self::Boolean),
            "toggle" => Some(Self::Toggle),
            "select" => Some(Self::Select),
            "textarea" => Some(Self::Textarea),
            "file" => Some(Self::File),
            "directory" => Some(Self::Directory),
            _ => None,
        }
    }

    /// Returns `true` when this widget represents a sensitive secret or password input.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::Secret | Self::Password)
    }
}

/// Extracted UI form field metadata derived from `config.schema.json` and `.ftl` locales.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UiFieldDescriptor {
    /// Property key in `config.schema.json`.
    pub key: String,
    /// JSON Schema `"type"` string, if declared.
    pub field_type: Option<String>,
    /// Effective UI widget (explicit `"x-ads-widget"` or inferred from schema type).
    pub widget: UiWidget,
    /// Explicit `"x-ads-widget"` hint, if present in the schema.
    pub explicit_widget: Option<UiWidget>,
    /// Whether `key` appears in the schema's top-level `"required"` list.
    pub required: bool,
    /// Inclusive minimum numeric constraint.
    pub minimum: Option<f64>,
    /// Inclusive maximum numeric constraint.
    pub maximum: Option<f64>,
    /// Exclusive minimum numeric constraint.
    pub exclusive_minimum: Option<f64>,
    /// Exclusive maximum numeric constraint.
    pub exclusive_maximum: Option<f64>,
    /// Minimum string length constraint.
    pub min_length: Option<u64>,
    /// Maximum string length constraint.
    pub max_length: Option<u64>,
    /// Regex pattern constraint.
    pub pattern: Option<String>,
    /// Allowed enum values, if specified.
    pub enum_values: Vec<Value>,
    /// Default value from schema, if specified.
    pub default_value: Option<Value>,
    /// Explicit `"x-ads-i18n-key"` message ID, if declared.
    pub i18n_key: Option<String>,
    /// Localized field label (with `"en"` and schema fallback).
    pub label: String,
    /// Localized field description (with `"en"` and schema fallback), if available.
    pub description: Option<String>,
}

struct LocaleBundle {
    bundle: FluentBundle<FluentResource>,
}

impl fmt::Debug for LocaleBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocaleBundle").finish_non_exhaustive()
    }
}

/// Loaded Fluent `.ftl` localization bundles for a plugin module.
#[derive(Debug, Default)]
pub struct PluginLocales {
    bundles: BTreeMap<String, LocaleBundle>,
}

impl PluginLocales {
    /// Parses a map of `locale_tag -> ftl_source` into validated Fluent bundles.
    pub fn from_ftl_map(entries: BTreeMap<String, String>) -> Result<Self, PluginError> {
        let mut bundles = BTreeMap::new();
        for (tag, source) in entries {
            let langid: LanguageIdentifier =
                tag.parse().map_err(|e| PluginError::InvalidLocale {
                    locale: tag.clone(),
                    details: format!("invalid BCP-47 tag: {e}"),
                })?;
            let canonical = langid.to_string();
            if bundles.contains_key(&canonical) {
                return Err(PluginError::InvalidLocale {
                    locale: canonical,
                    details: String::from("duplicate canonical locale tag"),
                });
            }
            let resource = FluentResource::try_new(source).map_err(|(_, errs)| {
                PluginError::InvalidLocale {
                    locale: canonical.clone(),
                    details: format!("Fluent parse errors: {errs:?}"),
                }
            })?;
            let mut bundle = FluentBundle::new_concurrent(vec![langid]);
            bundle
                .add_resource(resource)
                .map_err(|errs| PluginError::InvalidLocale {
                    locale: canonical.clone(),
                    details: format!("Fluent bundle error: {errs:?}"),
                })?;
            bundles.insert(canonical, LocaleBundle { bundle });
        }
        Ok(Self { bundles })
    }

    /// Loads all `*.ftl` files from a directory (`ru.ftl`, `en.ftl`, ...).
    pub fn from_dir(dir: &Path) -> Result<Self, PluginError> {
        if !dir.is_dir() {
            return Ok(Self::default());
        }
        let mut entries = BTreeMap::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("ftl"))
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                let content = fs::read_to_string(&path)?;
                entries.insert(stem.to_owned(), content);
            }
        }
        Self::from_ftl_map(entries)
    }

    /// Returns the sorted list of loaded canonical locale tags.
    #[must_use]
    pub fn locales(&self) -> Vec<&str> {
        self.bundles.keys().map(String::as_str).collect()
    }

    /// Resolves a Fluent message value for `locale`, falling back to language-only and `"en"`.
    #[must_use]
    pub fn localize(&self, locale: &str, message_id: &str) -> Option<String> {
        self.resolve_with_fallback(locale, |bundle| {
            let msg = bundle.get_message(message_id)?;
            let pattern = msg.value()?;
            let mut errors = Vec::new();
            Some(
                bundle
                    .format_pattern(pattern, None, &mut errors)
                    .into_owned(),
            )
        })
    }

    /// Resolves a Fluent message attribute (such as `.description`) for `locale`, falling back to `"en"`.
    #[must_use]
    pub fn localize_attribute(
        &self,
        locale: &str,
        message_id: &str,
        attr_id: &str,
    ) -> Option<String> {
        self.resolve_with_fallback(locale, |bundle| {
            let msg = bundle.get_message(message_id)?;
            let attr = msg.get_attribute(attr_id)?;
            let mut errors = Vec::new();
            Some(
                bundle
                    .format_pattern(attr.value(), None, &mut errors)
                    .into_owned(),
            )
        })
    }

    fn resolve_with_fallback<F>(&self, locale: &str, mut lookup: F) -> Option<String>
    where
        F: FnMut(&FluentBundle<FluentResource>) -> Option<String>,
    {
        if let Some(entry) = self.bundles.get(locale)
            && let Some(val) = lookup(&entry.bundle)
        {
            return Some(val);
        }

        let mut fallback_to_en = locale != "en";
        if let Ok(parsed) = locale.parse::<LanguageIdentifier>() {
            let canonical = parsed.to_string();
            if canonical != locale
                && let Some(entry) = self.bundles.get(&canonical)
                && let Some(val) = lookup(&entry.bundle)
            {
                return Some(val);
            }
            let lang_only = parsed.language.as_str();
            if lang_only != locale
                && lang_only != canonical
                && let Some(entry) = self.bundles.get(lang_only)
                && let Some(val) = lookup(&entry.bundle)
            {
                return Some(val);
            }
            if canonical == "en" || lang_only == "en" {
                fallback_to_en = false;
            }
        }

        if fallback_to_en && let Some(entry) = self.bundles.get("en") {
            return lookup(&entry.bundle);
        }

        None
    }
}

/// Compiled JSON Schema Draft 2020-12 validator and UI metadata extractor for `config.schema.json`.
pub struct ConfigSchema {
    raw: Value,
    validator: jsonschema::Validator,
}

impl fmt::Debug for ConfigSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigSchema")
            .field("raw", &self.raw)
            .finish_non_exhaustive()
    }
}

impl ConfigSchema {
    /// Parses and compiles a `config.schema.json` string using Draft 2020-12.
    pub fn from_json_str(schema_json: &str) -> Result<Self, PluginError> {
        let value: Value = serde_json::from_str(schema_json)
            .map_err(|e| PluginError::InvalidConfigSchema(format!("JSON parse error: {e}")))?;
        Self::from_value(value)
    }

    /// Compiles a parsed JSON Schema value using Draft 2020-12 and validates `x-ads-widget` hints.
    pub fn from_value(schema: Value) -> Result<Self, PluginError> {
        if !schema.is_object() {
            return Err(PluginError::InvalidConfigSchema(String::from(
                "config schema root must be a JSON object",
            )));
        }
        validate_ui_hints(&schema)?;

        let validator = jsonschema::draft202012::new(&schema)
            .map_err(|e| PluginError::InvalidConfigSchema(format!("schema compile error: {e}")))?;
        Ok(Self {
            raw: schema,
            validator,
        })
    }

    /// Returns the underlying JSON Schema value.
    #[must_use]
    pub const fn as_value(&self) -> &Value {
        &self.raw
    }

    /// Parses and validates a JSON configuration string against this schema.
    pub fn validate_json_str(&self, config_json: &str) -> Result<Value, PluginError> {
        let value: Value = serde_json::from_str(config_json).map_err(|e| {
            PluginError::ConfigValidationFailed(vec![format!("invalid JSON config: {e}")])
        })?;
        self.validate_value(&value)?;
        Ok(value)
    }

    /// Validates a parsed JSON configuration value against this schema.
    pub fn validate_value(&self, config: &Value) -> Result<(), PluginError> {
        let errors: Vec<String> = self
            .validator
            .iter_errors(config)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(PluginError::ConfigValidationFailed(errors))
        }
    }

    /// Extracts dynamic UI field descriptors from `"properties"` with constraints and `.ftl` labels.
    pub fn ui_descriptors(
        &self,
        locales: Option<&PluginLocales>,
        locale: &str,
    ) -> Result<Vec<UiFieldDescriptor>, PluginError> {
        let required_set = self
            .raw
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();

        let Some(props) = self.raw.get("properties").and_then(Value::as_object) else {
            return Ok(Vec::new());
        };

        let mut fields = Vec::with_capacity(props.len());
        for (key, prop_val) in props {
            let Some(prop_obj) = prop_val.as_object() else {
                return Err(PluginError::InvalidConfigSchema(format!(
                    "property '{key}' schema must be a JSON object"
                )));
            };

            let field_type = prop_obj
                .get("type")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let explicit_widget = parse_ui_widget_hint(key, prop_obj)?;

            let enum_values = prop_obj
                .get("enum")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let widget = explicit_widget.unwrap_or(if enum_values.is_empty() {
                match field_type.as_deref() {
                    Some("integer") => UiWidget::Integer,
                    Some("number") => UiWidget::Number,
                    Some("boolean") => UiWidget::Boolean,
                    _ => UiWidget::Text,
                }
            } else {
                UiWidget::Select
            });

            let i18n_key = prop_obj
                .get("x-ads-i18n-key")
                .and_then(Value::as_str)
                .map(str::to_owned);

            let label = resolve_label(locales, locale, key, i18n_key.as_deref(), prop_obj);
            let description =
                resolve_description(locales, locale, key, i18n_key.as_deref(), prop_obj);

            fields.push(UiFieldDescriptor {
                key: key.clone(),
                field_type,
                widget,
                explicit_widget,
                required: required_set.contains(key),
                minimum: prop_obj.get("minimum").and_then(Value::as_f64),
                maximum: prop_obj.get("maximum").and_then(Value::as_f64),
                exclusive_minimum: prop_obj.get("exclusiveMinimum").and_then(Value::as_f64),
                exclusive_maximum: prop_obj.get("exclusiveMaximum").and_then(Value::as_f64),
                min_length: prop_obj.get("minLength").and_then(Value::as_u64),
                max_length: prop_obj.get("maxLength").and_then(Value::as_u64),
                pattern: prop_obj
                    .get("pattern")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                enum_values,
                default_value: prop_obj.get("default").cloned(),
                i18n_key,
                label,
                description,
            });
        }

        Ok(fields)
    }

    /// Recursively collects dot-separated paths of properties whose `"x-ads-widget"` is
    /// `"secret"` or `"password"`, rejecting empty property names or names containing `'.'` on
    /// secret paths.
    pub fn secret_field_paths(&self) -> Result<BTreeSet<String>, PluginError> {
        let mut paths = BTreeSet::new();
        walk_schema_properties(
            &self.raw,
            None,
            false,
            &mut |path, path_has_invalid_segment, _prop_obj, widget| {
                if widget.is_some_and(UiWidget::is_secret) {
                    if path_has_invalid_segment {
                        return Err(PluginError::InvalidConfigSchema(format!(
                            "secret property path '{path}' cannot contain empty segments or '.' inside a property name"
                        )));
                    }
                    paths.insert(path.to_owned());
                }
                Ok(())
            },
        )?;
        Ok(paths)
    }
}

fn parse_ui_widget_hint(
    key: &str,
    prop_obj: &serde_json::Map<String, Value>,
) -> Result<Option<UiWidget>, PluginError> {
    let Some(widget_val) = prop_obj.get("x-ads-widget") else {
        return Ok(None);
    };
    let s = widget_val.as_str().ok_or_else(|| {
        PluginError::InvalidConfigSchema(format!("property '{key}' x-ads-widget must be a string"))
    })?;
    let widget = UiWidget::parse_str(s).ok_or_else(|| {
        PluginError::InvalidConfigSchema(format!("property '{key}' has unknown x-ads-widget '{s}'"))
    })?;
    Ok(Some(widget))
}

fn walk_schema_properties<F>(
    schema: &Value,
    prefix: Option<&str>,
    ancestor_has_invalid_segment: bool,
    visit: &mut F,
) -> Result<(), PluginError>
where
    F: FnMut(
        &str,
        bool,
        &serde_json::Map<String, Value>,
        Option<UiWidget>,
    ) -> Result<(), PluginError>,
{
    let Some(props_val) = schema.get("properties") else {
        return Ok(());
    };
    let Some(props) = props_val.as_object() else {
        let location = prefix.unwrap_or("root");
        return Err(PluginError::InvalidConfigSchema(format!(
            "'{location}' properties must be a JSON object"
        )));
    };
    for (key, prop) in props {
        let path = match prefix {
            Some(prefix) => format!("{prefix}.{key}"),
            None => key.clone(),
        };
        let Some(prop_obj) = prop.as_object() else {
            return Err(PluginError::InvalidConfigSchema(format!(
                "property '{path}' schema must be a JSON object"
            )));
        };
        let widget = parse_ui_widget_hint(&path, prop_obj)?;
        let path_has_invalid_segment =
            ancestor_has_invalid_segment || key.is_empty() || key.contains('.');
        visit(&path, path_has_invalid_segment, prop_obj, widget)?;
        walk_schema_properties(prop, Some(&path), path_has_invalid_segment, visit)?;
    }
    Ok(())
}

fn validate_ui_hints(schema: &Value) -> Result<(), PluginError> {
    walk_schema_properties(
        schema,
        None,
        false,
        &mut |path, _path_has_invalid_segment, prop_obj, _widget| {
            if let Some(i18n_val) = prop_obj.get("x-ads-i18n-key") {
                let Some(s) = i18n_val.as_str() else {
                    return Err(PluginError::InvalidConfigSchema(format!(
                        "property '{path}' x-ads-i18n-key must be a string"
                    )));
                };
                if s.is_empty() {
                    return Err(PluginError::InvalidConfigSchema(format!(
                        "property '{path}' x-ads-i18n-key cannot be empty"
                    )));
                }
            }
            Ok(())
        },
    )
}

fn resolve_label(
    locales: Option<&PluginLocales>,
    locale: &str,
    key: &str,
    i18n_key: Option<&str>,
    prop_obj: &serde_json::Map<String, Value>,
) -> String {
    if let Some(loc) = locales {
        if let Some(msg_id) = i18n_key
            && let Some(text) = loc.localize(locale, msg_id)
        {
            return text;
        }
        let label_key = format!("{key}-label");
        if let Some(text) = loc
            .localize(locale, &label_key)
            .or_else(|| loc.localize(locale, key))
        {
            return text;
        }
    }
    prop_obj
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or(key)
        .to_owned()
}

fn resolve_description(
    locales: Option<&PluginLocales>,
    locale: &str,
    key: &str,
    i18n_key: Option<&str>,
    prop_obj: &serde_json::Map<String, Value>,
) -> Option<String> {
    if let Some(loc) = locales {
        if let Some(msg_id) = i18n_key
            && let Some(text) = loc
                .localize_attribute(locale, msg_id, "description")
                .or_else(|| loc.localize(locale, &format!("{msg_id}-description")))
        {
            return Some(text);
        }
        if let Some(text) = loc
            .localize_attribute(locale, key, "description")
            .or_else(|| loc.localize(locale, &format!("{key}-description")))
        {
            return Some(text);
        }
    }
    prop_obj
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Execution isolation preference declared in `manifest.toml` (`"auto"` | `"out-of-process"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginIsolation {
    /// Respect trust origin: `OfficialRelease`/`AdminKey` run in-process, `Untrusted` runs out-of-process.
    #[default]
    Auto,
    /// Run native module out-of-process via `ads-plugin-host` regardless of trust origin.
    OutOfProcess,
}

impl PluginIsolation {
    /// Canonical lowercase manifest string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::OutOfProcess => "out-of-process",
        }
    }

    /// Parses a manifest `isolation` string.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "out-of-process" => Some(Self::OutOfProcess),
            _ => None,
        }
    }
}

/// Optional `[extractor]` metadata block in `manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ExtractorManifestMetadata {
    /// Primary canonical format name (e.g. `"pdf"`, `"sqlite"`, `"rar"`).
    pub format_name: String,
    /// Optional additional format names handled by this extractor.
    #[serde(default)]
    pub additional_formats: Vec<String>,
    /// Optional full list of supported format names.
    #[serde(default)]
    pub supported_formats: Vec<String>,
    /// Optional recognized lowercase file extensions (without leading dot).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Optional recognized MIME types.
    #[serde(default)]
    pub mime_types: Vec<String>,
    /// Optional tie-breaker priority (`0..=65535`).
    #[serde(default)]
    pub priority: Option<u16>,
    /// Whether this extractor emits nested child streams.
    #[serde(default)]
    pub is_container: bool,
    /// Whether this extractor supports `ReadPlan::FastScan` pushdown.
    #[serde(default)]
    pub supports_fast_scan: bool,
    /// Whether this extractor emits structured record batches.
    #[serde(default)]
    pub supports_structured_records: bool,
    /// Whether this extractor supports random-access byte striping.
    #[serde(default)]
    pub supports_random_access_striping: bool,
    /// Whether this extractor requires random-access reads (`read_at`).
    #[serde(default)]
    pub requires_random_access: bool,
    /// Whether this extractor supports on-demand Reveal resolution.
    #[serde(default)]
    pub supports_reveal_resolve: bool,
    /// Whether this extractor performs optical character recognition (OCR).
    #[serde(default)]
    pub supports_ocr: bool,
    /// Whether this extractor should defer worker/runtime initialization until first use.
    #[serde(default)]
    pub lazy_init: bool,
    /// Optional maximum number of out-of-process worker instances (`1..=64`).
    #[serde(default)]
    pub max_oop_workers: Option<usize>,
    /// Optional per-frame IPC deadline in milliseconds (`1_000..=300_000`).
    #[serde(default)]
    pub frame_deadline_ms: Option<u64>,
    /// Optional worker initialization deadline in milliseconds (`1_000..=300_000`).
    #[serde(default)]
    pub init_deadline_ms: Option<u64>,
}

impl ExtractorManifestMetadata {
    /// Returns deduplicated canonical format names (`format_name`, `additional_formats`, `supported_formats`).
    #[must_use]
    pub fn all_formats(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for fmt in std::iter::once(&self.format_name)
            .chain(self.additional_formats.iter())
            .chain(self.supported_formats.iter())
        {
            if !fmt.is_empty() && seen.insert(fmt.as_str()) {
                out.push(fmt.clone());
            }
        }
        out
    }
}

/// Default maximum chunks per `analyze_batch` invocation (`16`).
pub const DEFAULT_ANALYZER_MAX_BATCH_CHUNKS: u32 = 16;
/// Default maximum UTF-8 bytes per analyzer chunk (`65536`).
pub const DEFAULT_ANALYZER_MAX_CHUNK_BYTES: u32 = 65_536;
/// Minimum allowed `max_chunk_bytes` for an analyzer manifest (`1024`).
pub const MIN_ANALYZER_CHUNK_BYTES: u32 = 1024;

const fn default_analyzer_max_batch_chunks() -> u32 {
    DEFAULT_ANALYZER_MAX_BATCH_CHUNKS
}

const fn default_analyzer_max_chunk_bytes() -> u32 {
    DEFAULT_ANALYZER_MAX_CHUNK_BYTES
}

const fn default_analyzer_supports_field_names() -> bool {
    true
}

/// Optional `[analyzer]` metadata block in `manifest.toml` (strictly for `kind = "analyzer"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzerManifestMetadata {
    /// Non-empty list of canonical detector keys targeted by this analyzer.
    pub target_detectors: Vec<String>,
    /// Maximum chunks per `analyze_batch` call (`>= 1`, default `16`).
    #[serde(default = "default_analyzer_max_batch_chunks")]
    pub max_batch_chunks: u32,
    /// Maximum UTF-8 bytes per chunk (`>= 1024`, default `65536`).
    #[serde(default = "default_analyzer_max_chunk_bytes")]
    pub max_chunk_bytes: u32,
    /// Whether this analyzer consumes structured `field_name` metadata (default `true`).
    #[serde(default = "default_analyzer_supports_field_names")]
    pub supports_field_names: bool,
    /// Declarative peak RSS estimate in MiB (`>= 1` when specified).
    #[serde(default)]
    pub estimated_rss_mib: Option<u32>,
    /// Optional required ONNX Runtime ABI version label (e.g. `"1.20"`).
    #[serde(default)]
    pub ort_abi_version: Option<String>,
}

impl Default for AnalyzerManifestMetadata {
    fn default() -> Self {
        Self {
            target_detectors: Vec::new(),
            max_batch_chunks: DEFAULT_ANALYZER_MAX_BATCH_CHUNKS,
            max_chunk_bytes: DEFAULT_ANALYZER_MAX_CHUNK_BYTES,
            supports_field_names: true,
            estimated_rss_mib: None,
            ort_abi_version: None,
        }
    }
}

/// Default declarative compiled database footprint estimate in MiB (`4`).
pub const DEFAULT_ENGINE_ESTIMATED_DB_MIB: u32 = 4;

const fn default_engine_supports_utf8() -> bool {
    true
}

const fn default_engine_supports_som_leftmost() -> bool {
    true
}

/// Optional `[engine]` metadata block in `manifest.toml` (strictly for `kind = "engine"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineManifestMetadata {
    /// Regex engine dialect (strictly `"vectorscan"`).
    pub dialect: String,
    /// Whether the engine supports UTF-8 mode (default `true`).
    #[serde(default = "default_engine_supports_utf8")]
    pub supports_utf8: bool,
    /// Whether the engine supports `SOM_LEFTMOST` start-of-match tracking (default `true`).
    #[serde(default = "default_engine_supports_som_leftmost")]
    pub supports_som_leftmost: bool,
    /// Optional minimum CPU feature flags required by the engine binary.
    #[serde(default)]
    pub min_cpu_features: Vec<String>,
    /// Declarative compiled database footprint estimate in MiB (`>= 1` when specified).
    #[serde(default)]
    pub estimated_db_mib: Option<u32>,
}

/// Connector category declared in `[connector].category` (`"tabular"` | `"file_object"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorCategory {
    /// Tabular database/NoSQL connector emitting structured record streams (write-back forbidden).
    Tabular,
    /// File/object storage connector emitting byte streams (optional write-back).
    FileObject,
}

const fn default_connector_supports_test_connection() -> bool {
    true
}

/// Optional `[connector]` metadata block in `manifest.toml` (strictly for `kind = "connector"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct ConnectorManifestMetadata {
    /// Connector category (`"tabular"` or `"file_object"`).
    pub category: ConnectorCategory,
    /// Non-empty unique list of URI schemes handled by this connector (e.g. `["s3", "s3a"]`).
    pub uri_schemes: Vec<String>,
    /// Whether in-place write-back masking is supported (default `false`; forbidden for `tabular`).
    #[serde(default)]
    pub supports_write_back: bool,
    /// Whether `SourceCheckpoint` cursor resumption is supported (default `false`).
    #[serde(default)]
    pub supports_cursor_resume: bool,
    /// Whether thread-safe random-access reads (`read_bytes_at`) are supported (default `false`).
    #[serde(default)]
    pub supports_random_access: bool,
    /// Whether `test_connection` health probing is supported (default `true`).
    #[serde(default = "default_connector_supports_test_connection")]
    pub supports_test_connection: bool,
}

#[derive(Debug, Deserialize)]
struct RawManifest {
    id: String,
    version: String,
    kind: PluginKind,
    abi: PluginAbi,
    license: String,
    requires_core: String,
    capabilities: Vec<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    isolation: PluginIsolation,
    #[serde(default)]
    extractor: Option<ExtractorManifestMetadata>,
    #[serde(default)]
    analyzer: Option<AnalyzerManifestMetadata>,
    #[serde(default)]
    engine: Option<EngineManifestMetadata>,
    #[serde(default)]
    connector: Option<ConnectorManifestMetadata>,
    #[serde(default)]
    config_schema: Option<Value>,
}

/// Validated `manifest.toml` descriptor for a Plugin ABI v1 module.
#[derive(Debug, Clone, PartialEq)]
pub struct PluginManifest {
    /// Unique module identifier.
    pub id: String,
    /// Module semantic version.
    pub version: Version,
    /// Module role (`validator | analyzer | engine | extractor | connector | exporter`).
    pub kind: PluginKind,
    /// Execution ABI (`wasm-wit | native-c-abi`).
    pub abi: PluginAbi,
    /// SPDX license identifier or expression.
    pub license: String,
    /// Compatible ADS core host `SemVer` requirement range.
    pub requires_core: VersionReq,
    /// Declared module capabilities.
    pub capabilities: Vec<String>,
    /// Optional human-readable description.
    pub description: Option<String>,
    /// Execution isolation preference (`auto` | `out-of-process`).
    pub isolation: PluginIsolation,
    /// Optional `[extractor]` metadata block.
    pub extractor: Option<ExtractorManifestMetadata>,
    /// Optional `[analyzer]` metadata block (strictly for `kind = "analyzer"`).
    pub analyzer: Option<AnalyzerManifestMetadata>,
    /// Optional `[engine]` metadata block (strictly for `kind = "engine"`).
    pub engine: Option<EngineManifestMetadata>,
    /// Optional `[connector]` metadata block (strictly for `kind = "connector"`).
    pub connector: Option<ConnectorManifestMetadata>,
    /// Optional embedded JSON Schema configuration descriptor.
    pub config_schema: Option<Value>,
}

impl PluginManifest {
    /// Parses `manifest.toml`, validates against `spec/schema/module.schema.json`, checks
    /// `kind`/`abi` rules, and verifies `requires_core` compatibility against `host_core_version`.
    pub fn from_toml_str(toml_str: &str, host_core_version: &Version) -> Result<Self, PluginError> {
        let manifest = Self::from_toml_unchecked_core(toml_str)?;
        manifest.check_core_compatibility(host_core_version)?;
        Ok(manifest)
    }

    /// Parses and validates `manifest.toml` without checking `host_core_version`.
    pub fn from_toml_unchecked_core(toml_str: &str) -> Result<Self, PluginError> {
        let toml_val: toml::Value = toml::from_str(toml_str)
            .map_err(|e| PluginError::InvalidManifest(format!("TOML parse error: {e}")))?;
        let json_val = serde_json::to_value(&toml_val)
            .map_err(|e| PluginError::InvalidManifest(format!("JSON conversion error: {e}")))?;

        // Check `kind` + `abi` compatibility before `module.schema.json`'s `if/then` rule so
        // callers deterministically receive `IncompatibleAbiForKind`.
        if let (Some(kind_str), Some(abi_str)) = (
            json_val.get("kind").and_then(Value::as_str),
            json_val.get("abi").and_then(Value::as_str),
        ) && let (Some(kind), Some(abi)) = (
            PluginKind::parse_str(kind_str),
            PluginAbi::parse_str(abi_str),
        ) && kind.requires_native_abi()
            && abi != PluginAbi::NativeCAbi
        {
            return Err(PluginError::IncompatibleAbiForKind { kind, abi });
        }

        let validator = MODULE_SCHEMA_VALIDATOR
            .as_ref()
            .map_err(|msg| PluginError::InvalidManifest(msg.clone()))?;

        let schema_errors: Vec<String> = validator
            .iter_errors(&json_val)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        if !schema_errors.is_empty() {
            return Err(PluginError::InvalidManifest(schema_errors.join("; ")));
        }

        let raw: RawManifest = serde_json::from_value(json_val)
            .map_err(|e| PluginError::InvalidManifest(format!("manifest decode error: {e}")))?;

        let version = Version::parse(&raw.version).map_err(|e| {
            PluginError::InvalidManifest(format!("invalid version '{}': {e}", raw.version))
        })?;
        let requires_core = VersionReq::parse(&raw.requires_core).map_err(|e| {
            PluginError::InvalidManifest(format!(
                "invalid requires_core '{}': {e}",
                raw.requires_core
            ))
        })?;

        if let Some(ref extractor_meta) = raw.extractor {
            validate_extractor_metadata(raw.kind, extractor_meta)?;
        }

        if let Some(ref analyzer_meta) = raw.analyzer {
            validate_analyzer_metadata(raw.kind, analyzer_meta)?;
        }

        if let Some(ref engine_meta) = raw.engine {
            validate_engine_metadata(raw.kind, engine_meta)?;
        }

        if let Some(ref connector_meta) = raw.connector {
            validate_connector_metadata(raw.kind, connector_meta)?;
        }

        if let Some(ref cfg_schema) = raw.config_schema {
            let _ = ConfigSchema::from_value(cfg_schema.clone())?;
        }

        Ok(Self {
            id: raw.id,
            version,
            kind: raw.kind,
            abi: raw.abi,
            license: raw.license,
            requires_core,
            capabilities: raw.capabilities,
            description: raw.description,
            isolation: raw.isolation,
            extractor: raw.extractor,
            analyzer: raw.analyzer,
            engine: raw.engine,
            connector: raw.connector,
            config_schema: raw.config_schema,
        })
    }

    /// Checks whether `host_core_version` satisfies `self.requires_core`.
    pub fn check_core_compatibility(&self, host_core_version: &Version) -> Result<(), PluginError> {
        if !self.requires_core.matches(host_core_version) {
            return Err(PluginError::IncompatibleCoreVersion {
                required: self.requires_core.to_string(),
                host: host_core_version.to_string(),
            });
        }
        Ok(())
    }

    /// Returns the assigned `MemoryGovernor` pool for this module's `kind`.
    #[must_use]
    pub const fn pool(&self) -> PoolKind {
        self.kind.pool()
    }
}

fn validate_extractor_metadata(
    kind: PluginKind,
    extractor_meta: &ExtractorManifestMetadata,
) -> Result<(), PluginError> {
    if kind != PluginKind::Extractor {
        return Err(PluginError::InvalidManifest(format!(
            "[extractor] section is only allowed for kind = \"extractor\", got \"{}\"",
            kind.as_str()
        )));
    }
    if let Some(workers) = extractor_meta.max_oop_workers
        && !(1..=64).contains(&workers)
    {
        return Err(PluginError::InvalidManifest(format!(
            "[extractor].max_oop_workers must be in 1..=64, got {workers}"
        )));
    }
    if let Some(ms) = extractor_meta.frame_deadline_ms
        && !(1_000..=300_000).contains(&ms)
    {
        return Err(PluginError::InvalidManifest(format!(
            "[extractor].frame_deadline_ms must be in 1000..=300000, got {ms}"
        )));
    }
    if let Some(ms) = extractor_meta.init_deadline_ms
        && !(1_000..=300_000).contains(&ms)
    {
        return Err(PluginError::InvalidManifest(format!(
            "[extractor].init_deadline_ms must be in 1000..=300000, got {ms}"
        )));
    }
    Ok(())
}

fn validate_analyzer_metadata(
    kind: PluginKind,
    analyzer_meta: &AnalyzerManifestMetadata,
) -> Result<(), PluginError> {
    if kind != PluginKind::Analyzer {
        return Err(PluginError::InvalidManifest(format!(
            "[analyzer] section is only allowed for kind = \"analyzer\", got \"{}\"",
            kind.as_str()
        )));
    }
    if analyzer_meta.target_detectors.is_empty()
        || analyzer_meta.target_detectors.iter().any(String::is_empty)
    {
        return Err(PluginError::InvalidManifest(String::from(
            "[analyzer].target_detectors must be a non-empty list of non-empty detector keys",
        )));
    }
    if analyzer_meta.max_batch_chunks < 1 {
        return Err(PluginError::InvalidManifest(String::from(
            "[analyzer].max_batch_chunks must be >= 1",
        )));
    }
    if analyzer_meta.max_chunk_bytes < MIN_ANALYZER_CHUNK_BYTES {
        return Err(PluginError::InvalidManifest(format!(
            "[analyzer].max_chunk_bytes must be >= {MIN_ANALYZER_CHUNK_BYTES}"
        )));
    }
    if analyzer_meta.estimated_rss_mib.is_some_and(|v| v < 1) {
        return Err(PluginError::InvalidManifest(String::from(
            "[analyzer].estimated_rss_mib must be >= 1",
        )));
    }
    Ok(())
}

fn validate_engine_metadata(
    kind: PluginKind,
    engine_meta: &EngineManifestMetadata,
) -> Result<(), PluginError> {
    if kind != PluginKind::Engine {
        return Err(PluginError::InvalidManifest(format!(
            "[engine] section is only allowed for kind = \"engine\", got \"{}\"",
            kind.as_str()
        )));
    }
    if engine_meta.dialect != "vectorscan" {
        return Err(PluginError::InvalidManifest(format!(
            "[engine].dialect must be \"vectorscan\", got \"{}\"",
            engine_meta.dialect
        )));
    }
    if engine_meta.min_cpu_features.iter().any(String::is_empty) {
        return Err(PluginError::InvalidManifest(String::from(
            "[engine].min_cpu_features entries must be non-empty",
        )));
    }
    if engine_meta.estimated_db_mib.is_some_and(|v| v < 1) {
        return Err(PluginError::InvalidManifest(String::from(
            "[engine].estimated_db_mib must be >= 1",
        )));
    }
    Ok(())
}

fn validate_connector_metadata(
    kind: PluginKind,
    connector_meta: &ConnectorManifestMetadata,
) -> Result<(), PluginError> {
    if kind != PluginKind::Connector {
        return Err(PluginError::InvalidManifest(format!(
            "[connector] section is only allowed for kind = \"connector\", got \"{}\"",
            kind.as_str()
        )));
    }
    if connector_meta.uri_schemes.is_empty()
        || connector_meta
            .uri_schemes
            .iter()
            .any(|s| s.trim().is_empty())
    {
        return Err(PluginError::InvalidManifest(String::from(
            "[connector].uri_schemes must be a non-empty list of non-empty URI schemes",
        )));
    }
    let unique: BTreeSet<String> = connector_meta
        .uri_schemes
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    if unique.len() != connector_meta.uri_schemes.len() {
        return Err(PluginError::InvalidManifest(String::from(
            "[connector].uri_schemes must not contain duplicate entries",
        )));
    }
    if connector_meta.category == ConnectorCategory::Tabular && connector_meta.supports_write_back {
        return Err(PluginError::InvalidManifest(String::from(
            "[connector].supports_write_back cannot be true when category = \"tabular\"",
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_schema_properties_distinguishes_root_none_from_empty_key_prefix() {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "": {
                    "type": "object",
                    "properties": {
                        "token": { "type": "string", "x-ads-widget": "secret" }
                    }
                },
                "auth": {
                    "type": "object",
                    "properties": {
                        "token": { "type": "string", "x-ads-widget": "password" }
                    }
                }
            }
        });

        let mut visited = Vec::new();
        walk_schema_properties(&schema, None, false, &mut |path, invalid, _, widget| {
            visited.push((path.to_owned(), invalid, widget));
            Ok(())
        })
        .expect("walk should succeed");

        assert_eq!(
            visited,
            vec![
                (String::new(), true, None),
                (String::from(".token"), true, Some(UiWidget::Secret)),
                (String::from("auth"), false, None),
                (String::from("auth.token"), false, Some(UiWidget::Password)),
            ]
        );
    }

    #[test]
    fn walk_schema_properties_reports_distinct_location_for_root_and_empty_key() {
        let root_invalid = serde_json::json!({ "properties": 42 });
        let err = walk_schema_properties(&root_invalid, None, false, &mut |_, _, _, _| Ok(()))
            .expect_err("root non-object properties must fail");
        assert!(
            matches!(&err, PluginError::InvalidConfigSchema(msg) if msg.contains("'root'")),
            "expected 'root' in error, got {err:?}"
        );

        let empty_key_invalid = serde_json::json!({
            "properties": {
                "": {
                    "properties": 42
                }
            }
        });
        let err = walk_schema_properties(&empty_key_invalid, None, false, &mut |_, _, _, _| Ok(()))
            .expect_err("empty-key non-object properties must fail");
        assert!(
            matches!(&err, PluginError::InvalidConfigSchema(msg) if msg.contains("''") && !msg.contains("'root'")),
            "expected '' (not 'root') in error, got {err:?}"
        );
    }

    #[test]
    fn validate_extractor_metadata_enforces_kind_and_bounds() {
        let valid = ExtractorManifestMetadata {
            format_name: String::from("image"),
            supports_ocr: true,
            lazy_init: true,
            max_oop_workers: Some(1),
            frame_deadline_ms: Some(1_000),
            init_deadline_ms: Some(300_000),
            ..ExtractorManifestMetadata::default()
        };
        assert!(validate_extractor_metadata(PluginKind::Extractor, &valid).is_ok());
        assert!(validate_extractor_metadata(PluginKind::Analyzer, &valid).is_err());

        for bad_workers in [0, 65] {
            let mut m = valid.clone();
            m.max_oop_workers = Some(bad_workers);
            assert!(validate_extractor_metadata(PluginKind::Extractor, &m).is_err());
        }
        for bad_deadline in [999, 300_001] {
            let mut m = valid.clone();
            m.frame_deadline_ms = Some(bad_deadline);
            assert!(validate_extractor_metadata(PluginKind::Extractor, &m).is_err());

            let mut m2 = valid.clone();
            m2.init_deadline_ms = Some(bad_deadline);
            assert!(validate_extractor_metadata(PluginKind::Extractor, &m2).is_err());
        }
    }
}
