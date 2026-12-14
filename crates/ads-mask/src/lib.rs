//! UTF-8 format-preserving and partial masking kernel.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use core::fmt;

use ads_types::MaskedPreview;
use serde::{Deserialize, Serialize};

/// Masking strategy aligned with `ADS_MASK_*` in `angryscan.h` and `detector.schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u32)]
pub enum MaskStrategy {
    /// Mask every UTF-8 code point (`ADS_MASK_REDACT = 1`).
    #[default]
    Redact = 1,
    /// Keep at most `keep_first` leading code points when total > `keep_first` (`ADS_MASK_KEEP_FIRST = 2`).
    KeepFirst = 2,
    /// Keep at most `keep_last` trailing code points when total > `keep_last` (`ADS_MASK_KEEP_LAST = 3`).
    KeepLast = 3,
    /// Mask Unicode alphanumeric code points while preserving separators (`ADS_MASK_PRESERVE_FORMAT = 4`).
    PreserveFormat = 4,
    /// Replace non-empty values with a redacted label (`[<UPPER_SNAKE_KEY>]` or `[REDACTED]`, `ADS_MASK_REDACT_LABEL = 5`).
    RedactLabel = 5,
}

impl MaskStrategy {
    /// Returns the numeric representation matching `ADS_MASK_*` (`1..=5`).
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Converts a numeric `ADS_MASK_*` constant (`1..=5`) into [`MaskStrategy`].
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Redact),
            2 => Some(Self::KeepFirst),
            3 => Some(Self::KeepLast),
            4 => Some(Self::PreserveFormat),
            5 => Some(Self::RedactLabel),
            _ => None,
        }
    }
}

impl TryFrom<u32> for MaskStrategy {
    type Error = MaskError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::from_u32(value).ok_or(MaskError::InvalidStrategy(value))
    }
}

/// Configuration for masking a matched value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaskConfig {
    /// Masking strategy.
    pub strategy: MaskStrategy,
    /// Number of leading code points (or alphanumeric characters in `PreserveFormat`) to keep unmasked.
    pub keep_first: u32,
    /// Number of trailing code points (or alphanumeric characters in `PreserveFormat`) to keep unmasked.
    pub keep_last: u32,
    /// Replacement character emitted for masked code points.
    pub mask_char: char,
}

impl MaskConfig {
    /// Creates a [`MaskStrategy::Redact`] configuration.
    #[must_use]
    pub const fn redact(mask_char: char) -> Self {
        Self {
            strategy: MaskStrategy::Redact,
            keep_first: 0,
            keep_last: 0,
            mask_char,
        }
    }

    /// Creates a [`MaskStrategy::KeepFirst`] configuration.
    #[must_use]
    pub const fn keep_first(keep_first: u32, mask_char: char) -> Self {
        Self {
            strategy: MaskStrategy::KeepFirst,
            keep_first,
            keep_last: 0,
            mask_char,
        }
    }

    /// Creates a [`MaskStrategy::KeepLast`] configuration.
    #[must_use]
    pub const fn keep_last(keep_last: u32, mask_char: char) -> Self {
        Self {
            strategy: MaskStrategy::KeepLast,
            keep_first: 0,
            keep_last,
            mask_char,
        }
    }

    /// Creates a [`MaskStrategy::PreserveFormat`] configuration.
    #[must_use]
    pub const fn preserve_format(keep_first: u32, keep_last: u32, mask_char: char) -> Self {
        Self {
            strategy: MaskStrategy::PreserveFormat,
            keep_first,
            keep_last,
            mask_char,
        }
    }

    /// Creates a [`MaskStrategy::RedactLabel`] configuration.
    #[must_use]
    pub const fn redact_label() -> Self {
        Self {
            strategy: MaskStrategy::RedactLabel,
            keep_first: 0,
            keep_last: 0,
            mask_char: '*',
        }
    }

    /// Validates raw C-ABI integers (`ADS_MASK_*` and Unicode scalar `mask_char`).
    pub fn from_raw(
        strategy: u32,
        keep_first: u32,
        keep_last: u32,
        mask_char: u32,
    ) -> Result<Self, MaskError> {
        let strategy =
            MaskStrategy::from_u32(strategy).ok_or(MaskError::InvalidStrategy(strategy))?;
        let mask_char = char::from_u32(mask_char).ok_or(MaskError::InvalidMaskChar(mask_char))?;
        Ok(Self {
            strategy,
            keep_first,
            keep_last,
            mask_char,
        })
    }
}

impl Default for MaskConfig {
    fn default() -> Self {
        Self::redact('*')
    }
}

/// Errors produced when constructing a [`MaskConfig`] from raw ABI parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaskError {
    /// Strategy integer does not match `1..=5` (`ADS_MASK_*`).
    InvalidStrategy(u32),
    /// Mask character integer is not a valid Unicode scalar value.
    InvalidMaskChar(u32),
}

impl fmt::Display for MaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidStrategy(v) => write!(f, "invalid mask strategy: {v}"),
            Self::InvalidMaskChar(v) => write!(f, "invalid Unicode scalar for mask_char: {v:#x}"),
        }
    }
}

impl core::error::Error for MaskError {}

/// Formats `detector_key` as `[<UPPER_SNAKE_KEY>]` or falls back to `"[REDACTED]"`.
#[must_use]
pub fn format_redact_label(detector_key: &str) -> String {
    let mut out = String::with_capacity(detector_key.len() + 2);
    out.push('[');
    let mut pending_sep = false;
    let mut has_alnum = false;

    for ch in detector_key.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_sep && has_alnum {
                out.push('_');
            }
            out.push(ch.to_ascii_uppercase());
            has_alnum = true;
            pending_sep = false;
        } else {
            pending_sep = true;
        }
    }

    if !has_alnum {
        return String::from("[REDACTED]");
    }
    out.push(']');
    out
}

/// Appends the masked representation of `input` according to `cfg` into `out`.
pub fn mask_into(input: &str, cfg: &MaskConfig, out: &mut String) {
    if input.is_empty() {
        return;
    }

    match cfg.strategy {
        MaskStrategy::RedactLabel => {
            out.push_str("[REDACTED]");
            return;
        }
        MaskStrategy::Redact
        | MaskStrategy::KeepFirst
        | MaskStrategy::KeepLast
        | MaskStrategy::PreserveFormat => out.reserve(input.len()),
    }

    match cfg.strategy {
        MaskStrategy::Redact => {
            for _ in input.chars() {
                out.push(cfg.mask_char);
            }
        }
        MaskStrategy::KeepFirst => {
            let total = input.chars().count();
            let keep = cfg.keep_first as usize;
            if total <= keep {
                for _ in 0..total {
                    out.push(cfg.mask_char);
                }
            } else {
                for (idx, ch) in input.chars().enumerate() {
                    if idx < keep {
                        out.push(ch);
                    } else {
                        out.push(cfg.mask_char);
                    }
                }
            }
        }
        MaskStrategy::KeepLast => {
            let total = input.chars().count();
            let keep = cfg.keep_last as usize;
            if total <= keep {
                for _ in 0..total {
                    out.push(cfg.mask_char);
                }
            } else {
                let mask_end = total - keep;
                for (idx, ch) in input.chars().enumerate() {
                    if idx < mask_end {
                        out.push(cfg.mask_char);
                    } else {
                        out.push(ch);
                    }
                }
            }
        }
        MaskStrategy::PreserveFormat => {
            let maskable_total = input.chars().filter(|c| c.is_alphanumeric()).count();
            let keep_first = u64::from(cfg.keep_first);
            let keep_last = u64::from(cfg.keep_last);
            let mask_all = (maskable_total as u64) <= keep_first + keep_last;

            if mask_all {
                for ch in input.chars() {
                    if ch.is_alphanumeric() {
                        out.push(cfg.mask_char);
                    } else {
                        out.push(ch);
                    }
                }
            } else {
                let first_limit = cfg.keep_first as usize;
                let last_start = maskable_total - (cfg.keep_last as usize);
                let mut maskable_idx = 0usize;
                for ch in input.chars() {
                    if ch.is_alphanumeric() {
                        if maskable_idx < first_limit || maskable_idx >= last_start {
                            out.push(ch);
                        } else {
                            out.push(cfg.mask_char);
                        }
                        maskable_idx += 1;
                    } else {
                        out.push(ch);
                    }
                }
            }
        }
        MaskStrategy::RedactLabel => unreachable!("handled above"),
    }
}

/// Masks `input` according to `cfg` and returns an owned [`String`].
#[must_use]
pub fn mask_str(input: &str, cfg: &MaskConfig) -> String {
    let mut out = String::new();
    mask_into(input, cfg, &mut out);
    out
}

/// Masks `input` according to `cfg` using `detector_key` when `cfg.strategy` is [`MaskStrategy::RedactLabel`].
#[must_use]
pub fn mask_str_with_label(input: &str, cfg: &MaskConfig, detector_key: &str) -> String {
    match cfg.strategy {
        MaskStrategy::RedactLabel => {
            if input.is_empty() {
                String::new()
            } else {
                format_redact_label(detector_key)
            }
        }
        MaskStrategy::Redact
        | MaskStrategy::KeepFirst
        | MaskStrategy::KeepLast
        | MaskStrategy::PreserveFormat => mask_str(input, cfg),
    }
}

/// Masks `input` according to `cfg` and wraps the result in [`MaskedPreview`].
#[must_use]
pub fn mask_preview(input: &str, cfg: &MaskConfig) -> MaskedPreview {
    MaskedPreview::new(mask_str(input, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn preserve_format_card_pan() {
        let cfg = MaskConfig {
            strategy: MaskStrategy::PreserveFormat,
            keep_first: 4,
            keep_last: 4,
            mask_char: '*',
        };
        assert_eq!(mask_str("4276-3800-1234-5679", &cfg), "4276-****-****-5679");
    }

    #[test]
    fn keep_first_utf8_cyrillic() {
        let cfg = MaskConfig {
            strategy: MaskStrategy::KeepFirst,
            keep_first: 2,
            keep_last: 99, // ignored
            mask_char: '*',
        };
        assert_eq!(mask_str("Иванов", &cfg), "Ив****");
    }

    #[test]
    fn keep_last_utf8() {
        let cfg = MaskConfig {
            strategy: MaskStrategy::KeepLast,
            keep_first: 99, // ignored
            keep_last: 2,
            mask_char: '*',
        };
        assert_eq!(mask_str("Иванов", &cfg), "****ов");
    }

    #[test]
    fn short_secret_preserve_format_forces_full_mask() {
        let cfg = MaskConfig {
            strategy: MaskStrategy::PreserveFormat,
            keep_first: 4,
            keep_last: 4,
            mask_char: '*',
        };
        assert_eq!(mask_str("A1B2-C3D4", &cfg), "****-****");
        assert_eq!(mask_preview("A1B2-C3D4", &cfg).as_str(), "****-****");
    }

    #[test]
    fn redact_masks_all_code_points() {
        let cfg = MaskConfig {
            strategy: MaskStrategy::Redact,
            keep_first: 4,
            keep_last: 4,
            mask_char: '*',
        };
        assert_eq!(mask_str("4276-3800", &cfg), "*********");
    }

    #[test]
    fn keep_first_and_keep_last_force_full_mask_when_short_or_equal() {
        let kf = MaskConfig {
            strategy: MaskStrategy::KeepFirst,
            keep_first: 6,
            keep_last: 0,
            mask_char: '*',
        };
        assert_eq!(mask_str("Иванов", &kf), "******");
        assert_eq!(mask_str("Иван", &kf), "****");

        let kl = MaskConfig {
            strategy: MaskStrategy::KeepLast,
            keep_first: 0,
            keep_last: 6,
            mask_char: '*',
        };
        assert_eq!(mask_str("Иванов", &kl), "******");
        assert_eq!(mask_str("Иван", &kl), "****");
    }

    #[test]
    fn empty_input_returns_empty() {
        for strategy in [
            MaskStrategy::Redact,
            MaskStrategy::KeepFirst,
            MaskStrategy::KeepLast,
            MaskStrategy::PreserveFormat,
            MaskStrategy::RedactLabel,
        ] {
            let cfg = MaskConfig {
                strategy,
                keep_first: 4,
                keep_last: 4,
                mask_char: '*',
            };
            assert_eq!(mask_str("", &cfg), "");
        }
    }

    #[test]
    fn multibyte_mask_char() {
        let cfg = MaskConfig {
            strategy: MaskStrategy::PreserveFormat,
            keep_first: 2,
            keep_last: 2,
            mask_char: '•',
        };
        assert_eq!(mask_str("АБ-ВГ-ДЕ", &cfg), "АБ-••-ДЕ");
    }

    #[test]
    fn serde_matches_detector_schema() {
        let json = r#"{"strategy":"PreserveFormat","keep_first":4,"keep_last":4,"mask_char":"*"}"#;
        let cfg: MaskConfig = serde_json::from_str(json).expect("valid MaskConfig JSON");
        assert_eq!(cfg.strategy, MaskStrategy::PreserveFormat);
        assert_eq!(cfg.keep_first, 4);
        assert_eq!(cfg.keep_last, 4);
        assert_eq!(cfg.mask_char, '*');

        let roundtrip = serde_json::to_string(&cfg).expect("serialize");
        assert_eq!(roundtrip, json);

        // additionalProperties: false -> reject unknown fields
        let extra =
            r#"{"strategy":"Redact","keep_first":0,"keep_last":0,"mask_char":"*","extra":1}"#;
        assert!(serde_json::from_str::<MaskConfig>(extra).is_err());
    }

    #[test]
    fn from_raw_validates_strategy_and_mask_char() {
        let cfg = MaskConfig::from_raw(4, 2, 3, '*' as u32).expect("valid raw config");
        assert_eq!(cfg, MaskConfig::preserve_format(2, 3, '*'));
        let redact_label_cfg =
            MaskConfig::from_raw(5, 0, 0, '*' as u32).expect("valid RedactLabel raw config");
        assert_eq!(redact_label_cfg, MaskConfig::redact_label());
        assert_eq!(
            MaskConfig::from_raw(0, 0, 0, '*' as u32),
            Err(MaskError::InvalidStrategy(0))
        );
        assert_eq!(
            MaskConfig::from_raw(6, 0, 0, '*' as u32),
            Err(MaskError::InvalidStrategy(6))
        );
        assert_eq!(
            MaskConfig::from_raw(1, 0, 0, 0xD800),
            Err(MaskError::InvalidMaskChar(0xD800))
        );
    }

    #[test]
    fn redact_label_constructors_and_conversions() {
        assert_eq!(MaskStrategy::from_u32(5), Some(MaskStrategy::RedactLabel));
        assert_eq!(MaskStrategy::RedactLabel.as_u32(), 5);
        assert_eq!(
            MaskConfig::redact_label(),
            MaskConfig {
                strategy: MaskStrategy::RedactLabel,
                keep_first: 0,
                keep_last: 0,
                mask_char: '*',
            }
        );

        let json = r#"{"strategy":"RedactLabel","keep_first":0,"keep_last":0,"mask_char":"*"}"#;
        let parsed: MaskConfig = serde_json::from_str(json).expect("valid RedactLabel JSON");
        assert_eq!(parsed, MaskConfig::redact_label());
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), json);
    }

    #[test]
    fn format_redact_label_normalizes_keys_and_fallbacks() {
        assert_eq!(format_redact_label("card.pan"), "[CARD_PAN]");
        assert_eq!(format_redact_label("ru.full_name"), "[RU_FULL_NAME]");
        assert_eq!(format_redact_label("ru.inn.12"), "[RU_INN_12]");
        assert_eq!(format_redact_label("a..b--c/"), "[A_B_C]");
        assert_eq!(format_redact_label("..."), "[REDACTED]");
        assert_eq!(format_redact_label(""), "[REDACTED]");
        assert_eq!(format_redact_label("___"), "[REDACTED]");
        assert_eq!(format_redact_label("..x.."), "[X]");
    }

    #[test]
    fn redact_label_mask_str_and_mask_str_with_label() {
        let cfg = MaskConfig::redact_label();
        assert_eq!(mask_str("4276-3800-1234-5679", &cfg), "[REDACTED]");
        assert_eq!(mask_str("", &cfg), "");
        assert_eq!(
            mask_str_with_label("4276-3800-1234-5679", &cfg, "card.pan"),
            "[CARD_PAN]"
        );
        assert_eq!(
            mask_str_with_label("Иванов Иван", &cfg, "ru.full_name"),
            "[RU_FULL_NAME]"
        );
        assert_eq!(mask_str_with_label("secret", &cfg, "..."), "[REDACTED]");
        assert_eq!(mask_str_with_label("", &cfg, "card.pan"), "");

        let preserve_cfg = MaskConfig::preserve_format(4, 4, '*');
        assert_eq!(
            mask_str_with_label("4276-3800-1234-5679", &preserve_cfg, "card.pan"),
            "4276-****-****-5679"
        );
    }

    proptest! {
        #[test]
        fn short_utf8_inputs_leak_no_maskable_chars(
            s in "\\PC{0,16}",
            keep_first in 0u32..8,
            keep_last in 0u32..8,
            strategy_idx in 0usize..4,
            mask_char in prop_oneof![Just('*'), Just('•'), Just('█')],
        ) {
            let strategy = [
                MaskStrategy::Redact,
                MaskStrategy::KeepFirst,
                MaskStrategy::KeepLast,
                MaskStrategy::PreserveFormat,
            ][strategy_idx];
            let cfg = MaskConfig {
                strategy,
                keep_first,
                keep_last,
                mask_char,
            };
            let masked = mask_str(&s, &cfg);
            let total_cp = s.chars().count();
            prop_assert_eq!(masked.chars().count(), total_cp);

            match strategy {
                MaskStrategy::Redact => {
                    prop_assert!(masked.chars().all(|c| c == mask_char));
                }
                MaskStrategy::KeepFirst => {
                    if total_cp <= keep_first as usize {
                        prop_assert!(masked.chars().all(|c| c == mask_char));
                    }
                }
                MaskStrategy::KeepLast => {
                    if total_cp <= keep_last as usize {
                        prop_assert!(masked.chars().all(|c| c == mask_char));
                    }
                }
                MaskStrategy::PreserveFormat => {
                    let maskable = s.chars().filter(|c| c.is_alphanumeric()).count() as u64;
                    if maskable <= u64::from(keep_first) + u64::from(keep_last) {
                        for (orig, out_c) in s.chars().zip(masked.chars()) {
                            if orig.is_alphanumeric() {
                                prop_assert_eq!(out_c, mask_char);
                            } else {
                                prop_assert_eq!(out_c, orig);
                            }
                        }
                    }
                }
                MaskStrategy::RedactLabel => unreachable!("strategy_idx is 0..4"),
            }
        }
    }
}
