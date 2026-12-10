//! Unicode/ASCII+Cyrillic case-folding, `WordUnicode` boundaries, and UTF-8 alignment helpers.

pub(crate) use ads_engine_rust::{
    align_utf8_left, align_utf8_right, fold_ascii_cyrillic_char, has_left_word_unicode_boundary,
    has_right_word_unicode_boundary,
};

#[inline]
const fn fold_cyrillic_0xd0_pair(b1: u8) -> (u8, u8) {
    match b1 {
        0x80..=0x8F => (0xD1, b1 + 0x10),
        0x90..=0x9F => (0xD0, b1 + 0x20),
        0xA0..=0xAF => (0xD1, b1 - 0x20),
        _ => (0xD0, b1),
    }
}

/// Appends `src` converted to lowercase into `dst`, using a zero-branch fast-path for
/// ASCII and Cyrillic (`0xD0`) pairs and `char::to_lowercase()` for other Unicode scripts.
pub(crate) fn fold_lowercase_into(src: &str, dst: &mut Vec<u8>) {
    let bytes = src.as_bytes();
    dst.reserve(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            dst.push(if b0.is_ascii_uppercase() { b0 + 32 } else { b0 });
            i += 1;
        } else if b0 == 0xD0 && i + 1 < bytes.len() {
            let (f0, f1) = fold_cyrillic_0xd0_pair(bytes[i + 1]);
            dst.push(f0);
            dst.push(f1);
            i += 2;
        } else if let Some(ch) = src[i..].chars().next() {
            let mut utf8 = [0u8; 4];
            for lc in ch.to_lowercase() {
                let encoded = lc.encode_utf8(&mut utf8);
                dst.extend_from_slice(encoded.as_bytes());
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
}

/// Converts `src` to lowercase using [`fold_lowercase_into`].
#[must_use]
pub(crate) fn fold_lowercase_str(src: &str) -> String {
    let mut buf = Vec::with_capacity(src.len());
    fold_lowercase_into(src, &mut buf);
    String::from_utf8(buf).expect("Unicode lowercase folding preserves valid UTF-8")
}

/// Checks ASCII + Cyrillic case-insensitive prefix equality without allocation.
#[must_use]
pub(crate) fn starts_with_ascii_cyrillic_ci(haystack: &str, needle: &str) -> bool {
    let mut h_chars = haystack.chars();
    for n_ch in needle.chars() {
        let Some(h_ch) = h_chars.next() else {
            return false;
        };
        if fold_ascii_cyrillic_char(h_ch) != fold_ascii_cyrillic_char(n_ch) {
            return false;
        }
    }
    true
}

/// Checks ASCII + Cyrillic case-insensitive containment without allocation.
#[must_use]
pub(crate) fn contains_ascii_cyrillic_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    for (idx, _) in haystack.char_indices() {
        if starts_with_ascii_cyrillic_ci(&haystack[idx..], needle) {
            return true;
        }
    }
    false
}
