//! Embedded Project Fluent (`en` / `ru`) localization and BCP-47 locale resolution.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use ads_pack::Pack;
use fluent_bundle::FluentResource;
use fluent_bundle::concurrent::FluentBundle;
use unic_langid::LanguageIdentifier;

pub use fluent_bundle::FluentArgs;

/// Embedded English Fluent localization resource (`locales/en.ftl`).
pub const EN_FTL: &str = include_str!("../locales/en.ftl");

/// Embedded Russian Fluent localization resource (`locales/ru.ftl`).
pub const RU_FTL: &str = include_str!("../locales/ru.ftl");

struct LocaleBundle {
    bundle: FluentBundle<FluentResource>,
}

impl fmt::Debug for LocaleBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocaleBundle").finish_non_exhaustive()
    }
}

fn embedded_bundles() -> &'static Arc<BTreeMap<String, LocaleBundle>> {
    static BUNDLES: OnceLock<Arc<BTreeMap<String, LocaleBundle>>> = OnceLock::new();
    BUNDLES.get_or_init(|| {
        let mut map = BTreeMap::new();
        map.insert(String::from("en"), build_bundle("en", EN_FTL));
        map.insert(String::from("ru"), build_bundle("ru", RU_FTL));
        Arc::new(map)
    })
}

fn build_bundle(tag: &str, ftl_source: &str) -> LocaleBundle {
    let langid: LanguageIdentifier = tag
        .parse()
        .unwrap_or_else(|err| panic!("built-in locale tag '{tag}' must be valid: {err}"));
    let resource = FluentResource::try_new(ftl_source.to_owned())
        .unwrap_or_else(|(_, errs)| panic!("built-in {tag}.ftl must parse cleanly: {errs:?}"));
    let mut bundle = FluentBundle::new_concurrent(vec![langid]);
    bundle.set_use_isolating(false);
    bundle
        .add_resource(resource)
        .unwrap_or_else(|errs| panic!("built-in {tag}.ftl has duplicate messages: {errs:?}"));
    LocaleBundle { bundle }
}

/// Resolves `--lang` (`"auto"`, `"ru"`, `"en"`, or any BCP-47 tag) into a normalized BCP-47 locale string.
///
/// When `spec` is `"auto"` (or empty):
/// - If `env_locale` is `Some(raw)`, normalizes `raw` directly without reading process environment variables.
/// - If `env_locale` is `None`, inspects `LC_ALL` -> `LC_MESSAGES` -> `LANG`.
///
/// POSIX codesets/modifiers (`.UTF-8`, `@cyrillic`), underscores (`ru_RU` -> `ru-RU`), and special POSIX
/// locales (`"C"`, `"POSIX"`) are normalized via [`unic_langid::LanguageIdentifier`], falling back to `"en"`.
#[must_use]
pub fn resolve_locale(spec: &str, env_locale: Option<&str>) -> String {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        if let Some(explicit_env) = env_locale {
            return normalize_locale_tag(explicit_env);
        }
        return resolve_from_env(|var| std::env::var(var).ok());
    }
    normalize_locale_tag(trimmed)
}

fn resolve_from_env<F>(env: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(val) = env(var)
            && !val.trim().is_empty()
        {
            return normalize_locale_tag(&val);
        }
    }
    String::from("en")
}

fn normalize_locale_tag(raw: &str) -> String {
    let without_modifier = raw.trim().split('@').next().unwrap_or("");
    let without_codeset = without_modifier.split('.').next().unwrap_or("").trim();
    if without_codeset.is_empty()
        || without_codeset.eq_ignore_ascii_case("c")
        || without_codeset.eq_ignore_ascii_case("posix")
        || without_codeset.eq_ignore_ascii_case("auto")
    {
        return String::from("en");
    }

    let bcp47_candidate = without_codeset.replace('_', "-");
    match bcp47_candidate.parse::<LanguageIdentifier>() {
        Ok(langid) => langid.to_string(),
        Err(_) => String::from("en"),
    }
}

/// Thread-safe Project Fluent localizer backed by embedded `en.ftl` / `ru.ftl` and loaded `.adspack` locales.
#[derive(Clone)]
pub struct Localizer {
    locale: String,
    bundles: Arc<BTreeMap<String, LocaleBundle>>,
}

impl fmt::Debug for Localizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Localizer")
            .field("locale", &self.locale)
            .finish_non_exhaustive()
    }
}

impl Default for Localizer {
    fn default() -> Self {
        Self::new("en")
    }
}

impl Localizer {
    /// Creates a [`Localizer`] for `locale` (`"auto"`, `"ru"`, `"en"`, or any BCP-47 tag).
    #[must_use]
    pub fn new(locale: &str) -> Self {
        Self {
            locale: resolve_locale(locale, None),
            bundles: Arc::clone(embedded_bundles()),
        }
    }

    /// Creates a [`Localizer`] from a CLI `--lang` argument (`"auto"` resolves via `LC_ALL` -> `LC_MESSAGES` -> `LANG`).
    #[must_use]
    pub fn from_lang_arg(lang: &str) -> Self {
        Self::new(lang)
    }

    /// Returns the active normalized BCP-47 locale tag (never `"auto"`).
    #[must_use]
    pub fn locale(&self) -> &str {
        &self.locale
    }

    /// Formats a built-in message by `message_id` with BCP-47 fallback (`exact` -> `canonical` -> `lang` -> `"en"` -> `message_id`).
    #[must_use]
    pub fn t(&self, message_id: &str) -> String {
        self.format_message(message_id, None)
    }

    /// Formats a built-in message with [`FluentArgs`] and BCP-47 fallback.
    #[must_use]
    pub fn t_args(&self, message_id: &str, args: &FluentArgs<'_>) -> String {
        self.format_message(message_id, Some(args))
    }

    /// Resolves the localized display name of `detector_key` across loaded [`Pack`]s, falling back to `detector_key`.
    #[must_use]
    pub fn detector_name<P: std::borrow::Borrow<Pack>>(
        &self,
        packs: &[P],
        detector_key: &str,
    ) -> String {
        packs
            .iter()
            .find_map(|pack| pack.borrow().detector_name(&self.locale, detector_key))
            .unwrap_or_else(|| detector_key.to_owned())
    }

    /// Resolves the localized description of `detector_key` across loaded [`Pack`]s, if available.
    #[must_use]
    pub fn detector_description<P: std::borrow::Borrow<Pack>>(
        &self,
        packs: &[P],
        detector_key: &str,
    ) -> Option<String> {
        packs
            .iter()
            .find_map(|pack| pack.borrow().detector_description(&self.locale, detector_key))
    }

    fn format_message(&self, message_id: &str, args: Option<&FluentArgs<'_>>) -> String {
        if let Some(formatted) = self.format_in_locale(&self.locale, message_id, args) {
            return formatted;
        }

        let mut fallback_to_en = self.locale != "en";
        if let Ok(parsed) = self.locale.parse::<LanguageIdentifier>() {
            let canonical = parsed.to_string();
            if canonical != self.locale
                && let Some(formatted) = self.format_in_locale(&canonical, message_id, args)
            {
                return formatted;
            }
            let lang_only = parsed.language.as_str();
            if lang_only != self.locale
                && lang_only != canonical
                && let Some(formatted) = self.format_in_locale(lang_only, message_id, args)
            {
                return formatted;
            }
            if canonical == "en" || lang_only == "en" {
                fallback_to_en = false;
            }
        }

        if fallback_to_en && let Some(formatted) = self.format_in_locale("en", message_id, args) {
            return formatted;
        }

        message_id.to_owned()
    }

    fn format_in_locale(
        &self,
        locale: &str,
        message_id: &str,
        args: Option<&FluentArgs<'_>>,
    ) -> Option<String> {
        let entry = self.bundles.get(locale)?;
        let msg = entry.bundle.get_message(message_id)?;
        let pattern = msg.value()?;
        let mut errors = Vec::new();
        let value = entry.bundle.format_pattern(pattern, args, &mut errors);
        Some(value.into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_locale_checks_lc_all_then_lc_messages_then_lang() {
        let pick = |pairs: &[(&str, &str)]| -> String {
            resolve_from_env(|key| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            })
        };

        assert_eq!(
            pick(&[
                ("LC_ALL", "ru_RU.UTF-8"),
                ("LC_MESSAGES", "en_US.UTF-8"),
                ("LANG", "de_DE.UTF-8"),
            ]),
            "ru-RU"
        );
        assert_eq!(
            pick(&[
                ("LC_ALL", "   "),
                ("LC_MESSAGES", "ru_RU.UTF-8@cyrillic"),
                ("LANG", "en_US.UTF-8"),
            ]),
            "ru-RU"
        );
        assert_eq!(
            pick(&[("LANG", "en_US.UTF-8")]),
            "en-US"
        );
        assert_eq!(pick(&[("LC_ALL", "C.UTF-8")]), "en");
        assert_eq!(pick(&[]), "en");
    }
}
