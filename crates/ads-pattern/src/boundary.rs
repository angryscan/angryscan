//! Formal boundary specification and verification outside regex core patterns.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Forbidden adjacent character class at the left or right boundary of a candidate span.
///
/// Numeric kinds align with `ADS_BOUNDARY_*` constants in `spec/c/angryscan.h`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BoundarySpec {
    /// No boundary restriction (`ADS_BOUNDARY_NONE = 0`).
    #[default]
    None,
    /// Adjacent ASCII digit `[0-9]` is forbidden (`ADS_BOUNDARY_DIGIT = 1`).
    Digit,
    /// Adjacent ASCII alphanumeric `[A-Za-z0-9]` is forbidden (`ADS_BOUNDARY_ALNUM = 2`).
    Alnum,
    /// Adjacent ASCII word character `[A-Za-z0-9_]` is forbidden (`ADS_BOUNDARY_WORD_ASCII = 3`).
    WordAscii,
    /// Adjacent Unicode word character (`char::is_alphanumeric(c) || c == '_'`) is forbidden (`ADS_BOUNDARY_WORD_UNICODE = 4`).
    WordUnicode,
    /// Adjacent character in the explicit list is forbidden (`ADS_BOUNDARY_CUSTOM = 5`).
    CustomClass(#[serde(with = "custom_class_serde")] Vec<char>),
}

mod custom_class_serde {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(chars: &[char], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut s = String::with_capacity(chars.len());
        for &ch in chars {
            s.push(ch);
        }
        serializer.serialize_str(&s)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<char>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(s.chars().collect())
    }
}

impl BoundarySpec {
    /// Returns `true` if this boundary specification imposes no character restrictions
    /// (`None` or an empty `CustomClass`).
    #[must_use]
    pub fn is_unrestricted(&self) -> bool {
        match self {
            Self::None => true,
            Self::CustomClass(chars) => chars.is_empty(),
            Self::Digit | Self::Alnum | Self::WordAscii | Self::WordUnicode => false,
        }
    }
    /// Returns the numeric `ADS_BOUNDARY_*` kind code defined in `spec/c/angryscan.h`.
    #[must_use]
    pub const fn kind_code(&self) -> u32 {
        match self {
            Self::None => 0,
            Self::Digit => 1,
            Self::Alnum => 2,
            Self::WordAscii => 3,
            Self::WordUnicode => 4,
            Self::CustomClass(_) => 5,
        }
    }

    /// Returns `true` if `ch` belongs to the forbidden boundary class.
    #[must_use]
    pub fn matches_forbidden(&self, ch: char) -> bool {
        match self {
            Self::None => false,
            Self::Digit => ch.is_ascii_digit(),
            Self::Alnum => ch.is_ascii_alphanumeric(),
            Self::WordAscii => ch.is_ascii_alphanumeric() || ch == '_',
            Self::WordUnicode => ch.is_alphanumeric() || ch == '_',
            Self::CustomClass(chars) => chars.contains(&ch),
        }
    }
}

/// Left and right boundary rule evaluated around a candidate match `[val_start, val_end)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct BoundaryRule {
    /// Forbidden character class immediately preceding `val_start`.
    pub left: BoundarySpec,
    /// Forbidden character class immediately following `val_end`.
    pub right: BoundarySpec,
}

impl BoundaryRule {
    /// Creates an asymmetric boundary rule from `left` and `right` specifications.
    #[must_use]
    pub const fn new(left: BoundarySpec, right: BoundarySpec) -> Self {
        Self { left, right }
    }

    /// Creates a symmetric boundary rule using `spec` for both sides.
    #[must_use]
    pub fn symmetric(spec: BoundarySpec) -> Self {
        Self {
            left: spec.clone(),
            right: spec,
        }
    }

    /// Verifies the left boundary rule immediately preceding `start`.
    ///
    /// When `start == 0`, `is_bof` indicates whether index `0` is the true beginning of file/input;
    /// if `is_bof == false` (e.g., an interior read window) and `!left.is_unrestricted()`, the
    /// left boundary cannot be confirmed and returns `false`.
    #[must_use]
    pub fn check_left_boundary(&self, text: &str, start: usize, is_bof: bool) -> bool {
        if start > text.len() || !text.is_char_boundary(start) {
            return false;
        }
        if !self.left.is_unrestricted() {
            if start == 0 {
                if !is_bof {
                    return false;
                }
            } else if let Some(prev) = text[..start].chars().next_back()
                && self.left.matches_forbidden(prev)
            {
                return false;
            }
        }
        true
    }

    /// Verifies the right boundary rule immediately following `end`.
    ///
    /// When `end == text.len()`, `is_eof` indicates whether `text.len()` is the true end of
    /// file/input; if `is_eof == false` (e.g., an interior read window) and
    /// `!right.is_unrestricted()`, the right boundary cannot be confirmed and returns `false`.
    #[must_use]
    pub fn check_right_boundary(&self, text: &str, end: usize, is_eof: bool) -> bool {
        if end > text.len() || !text.is_char_boundary(end) {
            return false;
        }
        if !self.right.is_unrestricted() {
            if end == text.len() {
                if !is_eof {
                    return false;
                }
            } else if let Some(next) = text[end..].chars().next()
                && self.right.matches_forbidden(next)
            {
                return false;
            }
        }
        true
    }

    /// Verifies left and right boundary rules for `text[val_start..val_end]`.
    ///
    /// When `val_start == 0`, `is_bof` indicates whether index `0` is the true beginning of file/input;
    /// if `is_bof == false` (e.g., an interior read window) and `!left.is_unrestricted()`, the
    /// left boundary cannot be confirmed and returns `false`. The same applies symmetrically at
    /// `val_end == text.len()` with `is_eof` and `right`.
    #[must_use]
    #[allow(clippy::similar_names)]
    pub fn check_boundaries(
        &self,
        text: &str,
        val_start: usize,
        val_end: usize,
        is_bof: bool,
        is_eof: bool,
    ) -> bool {
        val_start <= val_end
            && self.check_left_boundary(text, val_start, is_bof)
            && self.check_right_boundary(text, val_end, is_eof)
    }
}
