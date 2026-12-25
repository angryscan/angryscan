//! Zero-allocation ASCII + Cyrillic case-folding and `WordUnicode` boundary helpers.

use memchr::memchr;

/// Folds a single character using strict ASCII (`A-Z -> a-z`) and Cyrillic (`А-Я/Ё -> а-я/ё`,
/// `U+0400..=U+040F -> U+0450..=U+045F`) lowercase mapping.
///
/// This mapping strictly preserves UTF-8 byte length (`ch.len_utf8() == folded.len_utf8()`).
#[must_use]
pub const fn fold_ascii_cyrillic_char(ch: char) -> char {
    match ch {
        'A'..='Z' => ((ch as u8) + 32) as char,
        '\u{0400}'..='\u{040F}' => match char::from_u32((ch as u32) + 0x50) {
            Some(c) => c,
            None => ch,
        },
        '\u{0410}'..='\u{042F}' => match char::from_u32((ch as u32) + 0x20) {
            Some(c) => c,
            None => ch,
        },
        _ => ch,
    }
}

#[inline]
const fn fold_cyrillic_0xd0_pair(b1: u8) -> (u8, u8) {
    match b1 {
        0x80..=0x8F => (0xD1, b1 + 0x10),
        0x90..=0x9F => (0xD0, b1 + 0x20),
        0xA0..=0xAF => (0xD1, b1 - 0x20),
        _ => (0xD0, b1),
    }
}

/// Appends `src` folded with strict ASCII + Cyrillic lowercase mapping into `dst`.
///
/// Preserves UTF-8 byte offsets 1-to-1 (`dst` grows by exactly `src.len()` bytes).
pub fn fold_ascii_cyrillic_into(src: &str, dst: &mut Vec<u8>) {
    let bytes = src.as_bytes();
    dst.reserve(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0.is_ascii_uppercase() {
            dst.push(b0 + 32);
            i += 1;
        } else if b0 == 0xD0 && i + 1 < bytes.len() {
            let (f0, f1) = fold_cyrillic_0xd0_pair(bytes[i + 1]);
            dst.push(f0);
            dst.push(f1);
            i += 2;
        } else {
            dst.push(b0);
            i += 1;
        }
    }
}

/// Writes `src` folded with strict ASCII + Cyrillic lowercase mapping into `dst[..src.len()]`.
///
/// Preserves UTF-8 byte offsets 1-to-1 and returns `src.len()`.
pub(crate) fn fold_ascii_cyrillic_to_buf(src: &str, dst: &mut [u8]) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    debug_assert!(dst.len() >= len);
    let out = &mut dst[..len];

    // Step 1: fixed-stride branchless ASCII lowercase copy (auto-vectorized to SIMD;
    // leaves all multi-byte UTF-8 bytes >= 0x80 untouched).
    for (d, &b) in out.iter_mut().zip(bytes.iter()) {
        *d = b.to_ascii_lowercase();
    }

    // Step 2: fold 2-byte uppercase Cyrillic pairs `[0xD0, 0x80..=0xAF]` in-place.
    // Fast-exit via SIMD `memchr` when no `0xD0` lead byte is present.
    if let Some(first_d0) = memchr(0xD0, out) {
        let mut i = first_d0;
        while i + 1 < len {
            if out[i] == 0xD0 {
                let b1 = out[i + 1];
                if (0x80..=0xAF).contains(&b1) {
                    let (f0, f1) = fold_cyrillic_0xd0_pair(b1);
                    out[i] = f0;
                    out[i + 1] = f1;
                }
                i += 2;
            } else {
                i += 1;
            }
        }
    }

    len
}

/// Returns `src` folded with strict ASCII + Cyrillic lowercase mapping.
#[must_use]
pub fn fold_ascii_cyrillic_str(src: &str) -> String {
    let mut buf = Vec::with_capacity(src.len());
    fold_ascii_cyrillic_into(src, &mut buf);
    String::from_utf8(buf).expect("ASCII+Cyrillic folding preserves valid UTF-8")
}

/// Returns `true` if `haystack` contains `folded_needle` (already folded via
/// [`fold_ascii_cyrillic_str`]) under strict ASCII + Cyrillic case-folding.
#[must_use]
pub fn contains_ascii_cyrillic_ci(haystack: &str, folded_needle: &str) -> bool {
    let nb = folded_needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    if hb.len() < nb.len() {
        return false;
    }
    let limit = hb.len() - nb.len();
    let mut i = 0usize;
    while i <= limit {
        if (hb[i] & 0b1100_0000) != 0b1000_0000
            && eq_folded_ascii_cyrillic(&hb[i..i + nb.len()], nb)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Compares `raw` against an already folded `folded_needle` of equal byte length.
#[must_use]
pub fn eq_folded_ascii_cyrillic(raw: &[u8], folded_needle: &[u8]) -> bool {
    if raw.len() != folded_needle.len() {
        return false;
    }
    let n = raw.len();
    let mut k = 0usize;
    while k < n {
        let b0 = raw[k];
        if b0 == 0xD0 {
            if k + 1 >= n {
                return false;
            }
            let (f0, f1) = fold_cyrillic_0xd0_pair(raw[k + 1]);
            if f0 != folded_needle[k] || f1 != folded_needle[k + 1] {
                return false;
            }
            k += 2;
        } else if b0 == folded_needle[k] || (b0.is_ascii_uppercase() && b0 + 32 == folded_needle[k])
        {
            k += 1;
        } else {
            return false;
        }
    }
    true
}

/// Returns `true` if `ch` is a Unicode word character (`ch.is_alphanumeric() || ch == '_'`).
#[must_use]
pub fn is_word_unicode_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Checks whether a left `WordUnicode` boundary holds immediately before byte offset `pos`.
#[must_use]
pub fn has_left_word_unicode_boundary(text: &str, pos: usize, is_bof: bool) -> bool {
    if pos > text.len() || !text.is_char_boundary(pos) {
        return false;
    }
    if pos == 0 {
        return is_bof;
    }
    text[..pos]
        .chars()
        .next_back()
        .is_none_or(|ch| !is_word_unicode_char(ch))
}

/// Checks whether a right `WordUnicode` boundary holds immediately after byte offset `pos`.
#[must_use]
pub fn has_right_word_unicode_boundary(text: &str, pos: usize, is_eof: bool) -> bool {
    if pos > text.len() || !text.is_char_boundary(pos) {
        return false;
    }
    if pos == text.len() {
        return is_eof;
    }
    text[pos..]
        .chars()
        .next()
        .is_none_or(|ch| !is_word_unicode_char(ch))
}

/// Aligns `raw_pos` leftwards to a valid UTF-8 char boundary in `text`.
#[must_use]
pub fn align_utf8_left(text: &str, raw_pos: usize) -> usize {
    let mut pos = raw_pos.min(text.len());
    while pos > 0 && !text.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// Aligns `raw_pos` rightwards to a valid UTF-8 char boundary in `text`.
#[must_use]
pub fn align_utf8_right(text: &str, raw_pos: usize) -> usize {
    let mut pos = raw_pos.min(text.len());
    while pos < text.len() && !text.is_char_boundary(pos) {
        pos += 1;
    }
    pos
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_ascii_cyrillic_to_buf_matches_char_wise_folding_across_mixed_utf8() {
        let mut sample = String::new();
        for cp in 0u32..=0x0550 {
            if let Some(ch) = char::from_u32(cp) {
                sample.push(ch);
            }
        }
        sample.push_str(" — Привет, МИР! ЁЖ/ёж 12345 \u{00A0}\u{202F} 漢字 🚀 ABCxyz");

        let expected: String = sample.chars().map(fold_ascii_cyrillic_char).collect();
        assert_eq!(expected.len(), sample.len());

        let mut buf = vec![0u8; sample.len()];
        let written = fold_ascii_cyrillic_to_buf(&sample, &mut buf);
        assert_eq!(written, sample.len());
        assert_eq!(&buf[..written], expected.as_bytes());
    }
}
