//! Zero-allocation structural and statistical validators.

use crate::{DateOrder, FstSet, SpanSelector, TokenMatchMode, Verdict};

/// Rejects empty, single-character, constant, and strictly monotonic (+1/-1) sequences.
#[must_use]
pub fn validate_not_degenerate(input: &[u8]) -> Verdict {
    if let Ok(s) = core::str::from_utf8(input) {
        validate_degenerate_iter(s.chars().map(|c| c as u32))
    } else {
        validate_degenerate_iter(input.iter().copied().map(u32::from))
    }
}

fn validate_degenerate_iter(mut iter: impl Iterator<Item = u32>) -> Verdict {
    let Some(first) = iter.next() else {
        return Verdict::Fail;
    };
    let mut prev = first;
    let mut count = 1usize;

    let mut all_same = true;
    let mut inc_linear = true;
    let mut dec_linear = true;
    let mut inc_digit_cyc = is_ascii_digit_cp(first);
    let mut dec_digit_cyc = is_ascii_digit_cp(first);
    let mut inc_lower_cyc = is_ascii_lower_cp(first);
    let mut dec_lower_cyc = is_ascii_lower_cp(first);
    let mut inc_upper_cyc = is_ascii_upper_cp(first);
    let mut dec_upper_cyc = is_ascii_upper_cp(first);

    for cur in iter {
        count += 1;
        if cur != prev {
            all_same = false;
        }
        if cur != prev.saturating_add(1) {
            inc_linear = false;
        }
        if prev != cur.saturating_add(1) {
            dec_linear = false;
        }

        inc_digit_cyc =
            inc_digit_cyc && is_cyc_step(cur, prev, u32::from(b'0'), 10, is_ascii_digit_cp);
        dec_digit_cyc =
            dec_digit_cyc && is_cyc_step(prev, cur, u32::from(b'0'), 10, is_ascii_digit_cp);
        inc_lower_cyc =
            inc_lower_cyc && is_cyc_step(cur, prev, u32::from(b'a'), 26, is_ascii_lower_cp);
        dec_lower_cyc =
            dec_lower_cyc && is_cyc_step(prev, cur, u32::from(b'a'), 26, is_ascii_lower_cp);
        inc_upper_cyc =
            inc_upper_cyc && is_cyc_step(cur, prev, u32::from(b'A'), 26, is_ascii_upper_cp);
        dec_upper_cyc =
            dec_upper_cyc && is_cyc_step(prev, cur, u32::from(b'A'), 26, is_ascii_upper_cp);

        prev = cur;
    }

    if count < 2
        || all_same
        || inc_linear
        || dec_linear
        || inc_digit_cyc
        || dec_digit_cyc
        || inc_lower_cyc
        || dec_lower_cyc
        || inc_upper_cyc
        || dec_upper_cyc
    {
        Verdict::Fail
    } else {
        Verdict::Pass
    }
}

#[inline]
fn is_cyc_step(next: u32, prev: u32, base: u32, modulo: u32, in_alphabet: fn(u32) -> bool) -> bool {
    in_alphabet(next) && in_alphabet(prev) && ((next - base) == (prev - base + 1) % modulo)
}

#[inline]
const fn is_ascii_digit_cp(cp: u32) -> bool {
    cp >= b'0' as u32 && cp <= b'9' as u32
}

#[inline]
const fn is_ascii_lower_cp(cp: u32) -> bool {
    cp >= b'a' as u32 && cp <= b'z' as u32
}

#[inline]
const fn is_ascii_upper_cp(cp: u32) -> bool {
    cp >= b'A' as u32 && cp <= b'Z' as u32
}

fn parse_digits_u32(slice: &[u8]) -> Option<u32> {
    if slice.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}

const fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Validates Gregorian calendar dates (`YYYY-MM-DD`, `YYYY/MM/DD`, `YYYY.MM.DD`, `YYYYMMDD`, `DD.MM.YYYY`, `DD/MM/YYYY`, `DD-MM-YYYY`).
#[must_use]
pub fn validate_calendar_date(input: &[u8]) -> Verdict {
    let parsed = match input.len() {
        8 => {
            let y = parse_digits_u32(&input[0..4]);
            let m = parse_digits_u32(&input[4..6]);
            let d = parse_digits_u32(&input[6..8]);
            y.zip(m).zip(d).map(|((y, m), d)| (y, m, d))
        }
        10 => {
            let ymd_sep = input[4];
            let dmy_sep = input[2];
            if matches!(ymd_sep, b'-' | b'/' | b'.') && input[7] == ymd_sep {
                let y = parse_digits_u32(&input[0..4]);
                let m = parse_digits_u32(&input[5..7]);
                let d = parse_digits_u32(&input[8..10]);
                y.zip(m).zip(d).map(|((y, m), d)| (y, m, d))
            } else if matches!(dmy_sep, b'.' | b'/' | b'-') && input[5] == dmy_sep {
                let d = parse_digits_u32(&input[0..2]);
                let m = parse_digits_u32(&input[3..5]);
                let y = parse_digits_u32(&input[6..10]);
                y.zip(m).zip(d).map(|((y, m), d)| (y, m, d))
            } else {
                None
            }
        }
        _ => None,
    };

    let Some((year, month, day)) = parsed else {
        return Verdict::Fail;
    };
    if year == 0 || !(1..=12).contains(&month) {
        return Verdict::Fail;
    }
    let max_day = days_in_month(year, month);
    if (1..=max_day).contains(&day) {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// Validates Shannon entropy in bits per UTF-8 character (`>= min_bits_per_char`).
#[must_use]
pub fn validate_shannon_entropy(input: &[u8], min_bits_per_char: f32) -> Verdict {
    if min_bits_per_char.is_nan() {
        return Verdict::Fail;
    }
    let Some(entropy) = shannon_entropy_bits_per_char(input) else {
        return Verdict::Fail;
    };
    if entropy >= f64::from(min_bits_per_char) {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

fn shannon_entropy_bits_per_char(input: &[u8]) -> Option<f64> {
    if input.is_empty() {
        return None;
    }
    let text = core::str::from_utf8(input).ok()?;

    let mut ascii_counts = [0u32; 128];
    let mut total = 0u32;
    let mut has_non_ascii = false;

    for ch in text.chars() {
        let cp = ch as u32;
        if cp < 128 {
            ascii_counts[cp as usize] += 1;
        } else {
            has_non_ascii = true;
        }
        total += 1;
    }

    if total == 0 {
        return None;
    }

    let mut weighted_sum = 0.0f64;
    for &cnt in &ascii_counts {
        if cnt > 0 {
            let c = f64::from(cnt);
            weighted_sum += c * libm::log2(c);
        }
    }

    if has_non_ascii {
        weighted_sum += non_ascii_weighted_sum(text)?;
    }

    let n = f64::from(total);
    Some((libm::log2(n) - weighted_sum / n).max(0.0))
}

#[inline(never)]
fn non_ascii_weighted_sum(text: &str) -> Option<f64> {
    const TABLE_CAP: usize = 4096;
    const MASK: usize = TABLE_CAP - 1;

    // Separate key/count arrays keep each stack array <= 16 KiB (clippy::large_stack_arrays).
    // Key == 0 marks an empty slot since 0 is ASCII.
    let mut keys = [0u32; TABLE_CAP];
    let mut counts = [0u32; TABLE_CAP];
    let mut used = 0usize;

    for ch in text.chars() {
        let cp = ch as u32;
        if cp < 128 {
            continue;
        }
        let mut idx = (cp.wrapping_mul(0x9e37_79b9) as usize) & MASK;
        loop {
            if keys[idx] == cp {
                counts[idx] += 1;
                break;
            }
            if keys[idx] == 0 {
                if used >= TABLE_CAP - (TABLE_CAP / 4) {
                    return None;
                }
                keys[idx] = cp;
                counts[idx] = 1;
                used += 1;
                break;
            }
            idx = (idx + 1) & MASK;
        }
    }

    let mut sum = 0.0f64;
    for (idx, &key) in keys.iter().enumerate() {
        let cnt = counts[idx];
        if key != 0 && cnt > 0 {
            let c = f64::from(cnt);
            sum += c * libm::log2(c);
        }
    }
    Some(sum)
}

#[inline]
const fn base64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn is_valid_base64url(seg: &[u8]) -> bool {
    if seg.is_empty() || seg.len() % 4 == 1 {
        return false;
    }
    let mut data_len = seg.len();
    while data_len > 0 && seg[data_len - 1] == b'=' {
        data_len -= 1;
    }
    let pad = seg.len() - data_len;
    if pad > 2 || (pad > 0 && seg.len() % 4 != 0) {
        return false;
    }
    seg[..data_len].iter().all(|&b| base64url_val(b).is_some())
}

fn decode_base64url_into(seg: &[u8], out: &mut [u8]) -> Option<usize> {
    if !is_valid_base64url(seg) {
        return None;
    }
    let mut data_len = seg.len();
    while data_len > 0 && seg[data_len - 1] == b'=' {
        data_len -= 1;
    }
    let data = &seg[..data_len];

    let mut written = 0usize;
    let mut offset = 0usize;
    while offset + 4 <= data.len() {
        let s0 = base64url_val(data[offset])?;
        let s1 = base64url_val(data[offset + 1])?;
        let s2 = base64url_val(data[offset + 2])?;
        let s3 = base64url_val(data[offset + 3])?;
        let triple = (s0 << 18) | (s1 << 12) | (s2 << 6) | s3;
        if written + 3 > out.len() {
            return None;
        }
        out[written] = ((triple >> 16) & 0xff) as u8;
        out[written + 1] = ((triple >> 8) & 0xff) as u8;
        out[written + 2] = (triple & 0xff) as u8;
        written += 3;
        offset += 4;
    }

    match data.len() - offset {
        0 => {}
        2 => {
            let s0 = base64url_val(data[offset])?;
            let s1 = base64url_val(data[offset + 1])?;
            if written + 1 > out.len() {
                return None;
            }
            out[written] = (((s0 << 2) | (s1 >> 4)) & 0xff) as u8;
            written += 1;
        }
        3 => {
            let s0 = base64url_val(data[offset])?;
            let s1 = base64url_val(data[offset + 1])?;
            let s2 = base64url_val(data[offset + 2])?;
            if written + 2 > out.len() {
                return None;
            }
            let val = (s0 << 10) | (s1 << 4) | (s2 >> 2);
            out[written] = ((val >> 8) & 0xff) as u8;
            out[written + 1] = (val & 0xff) as u8;
            written += 2;
        }
        _ => return None,
    }

    Some(written)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerKind {
    Object { expect_key: bool },
    Array,
}

struct JsonHeaderCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonHeaderCursor<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_string_eq_alg(&mut self) -> Option<bool> {
        if self.bytes.get(self.pos).copied() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let mut has_escape = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let raw = &self.bytes[start..self.pos];
                self.pos += 1;
                return Some(!has_escape && raw == b"alg");
            }
            if b < 0x20 {
                return None;
            }
            if b == b'\\' {
                has_escape = true;
                self.pos += 1;
                let esc = *self.bytes.get(self.pos)?;
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.pos += 1,
                    b'u' => {
                        self.pos += 1;
                        for _ in 0..4 {
                            if !self.bytes.get(self.pos)?.is_ascii_hexdigit() {
                                return None;
                            }
                            self.pos += 1;
                        }
                    }
                    _ => return None,
                }
            } else {
                self.pos += 1;
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<()> {
        if self.bytes.get(self.pos).copied() == Some(b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos).copied()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                self.pos += 1;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.bytes.get(self.pos).copied() == Some(b'.') {
            self.pos += 1;
            if !self.bytes.get(self.pos)?.is_ascii_digit() {
                return None;
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos).copied(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos).copied(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.bytes.get(self.pos)?.is_ascii_digit() {
                return None;
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        Some(())
    }

    fn parse_literal(&mut self, lit: &[u8]) -> Option<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Some(())
        } else {
            None
        }
    }
}

fn consume_json_value(
    cur: &mut JsonHeaderCursor<'_>,
    stack: &mut [ContainerKind; 32],
    depth: &mut usize,
) -> Option<bool> {
    let first = cur.bytes.get(cur.pos).copied()?;
    match first {
        b'"' => {
            cur.parse_string_eq_alg()?;
            Some(true)
        }
        b'{' => {
            if *depth >= stack.len() {
                return None;
            }
            cur.pos += 1;
            cur.skip_ws();
            if cur.bytes.get(cur.pos).copied() == Some(b'}') {
                cur.pos += 1;
                Some(false)
            } else {
                stack[*depth] = ContainerKind::Object { expect_key: true };
                *depth += 1;
                None
            }
        }
        b'[' => {
            if *depth >= stack.len() {
                return None;
            }
            cur.pos += 1;
            cur.skip_ws();
            if cur.bytes.get(cur.pos).copied() == Some(b']') {
                cur.pos += 1;
                Some(false)
            } else {
                stack[*depth] = ContainerKind::Array;
                *depth += 1;
                None
            }
        }
        b't' => {
            cur.parse_literal(b"true")?;
            Some(false)
        }
        b'f' => {
            cur.parse_literal(b"false")?;
            Some(false)
        }
        b'n' => {
            cur.parse_literal(b"null")?;
            Some(false)
        }
        b'-' | b'0'..=b'9' => {
            cur.parse_number()?;
            Some(false)
        }
        _ => None,
    }
}

fn advance_json_delimiters(
    cur: &mut JsonHeaderCursor<'_>,
    stack: &mut [ContainerKind; 32],
    depth: &mut usize,
) -> bool {
    loop {
        cur.skip_ws();
        let Some(next) = cur.bytes.get(cur.pos).copied() else {
            return false;
        };
        match (stack[*depth - 1], next) {
            (ContainerKind::Object { .. }, b',') => {
                cur.pos += 1;
                stack[*depth - 1] = ContainerKind::Object { expect_key: true };
                return true;
            }
            (ContainerKind::Array, b',') => {
                cur.pos += 1;
                return true;
            }
            (ContainerKind::Object { .. }, b'}') | (ContainerKind::Array, b']') => {
                cur.pos += 1;
                *depth -= 1;
                if *depth == 0 {
                    return true;
                }
            }
            _ => return false,
        }
    }
}

fn validate_jwt_json_object(bytes: &[u8]) -> bool {
    const MAX_JSON_DEPTH: usize = 32;
    let mut cur = JsonHeaderCursor { bytes, pos: 0 };
    cur.skip_ws();
    if cur.bytes.get(cur.pos).copied() != Some(b'{') {
        return false;
    }
    cur.pos += 1;
    cur.skip_ws();
    if cur.bytes.get(cur.pos).copied() == Some(b'}') {
        return false;
    }

    let mut stack = [ContainerKind::Object { expect_key: true }; MAX_JSON_DEPTH];
    let mut depth = 1usize;
    let mut has_string_alg = false;
    let mut top_key_is_alg = false;

    while depth > 0 {
        cur.skip_ws();
        match stack[depth - 1] {
            ContainerKind::Object { expect_key: true } => {
                let Some(is_alg) = cur.parse_string_eq_alg() else {
                    return false;
                };
                if depth == 1 {
                    top_key_is_alg = is_alg;
                }
                cur.skip_ws();
                if cur.bytes.get(cur.pos).copied() != Some(b':') {
                    return false;
                }
                cur.pos += 1;
                stack[depth - 1] = ContainerKind::Object { expect_key: false };
            }
            ContainerKind::Object { expect_key: false } | ContainerKind::Array => {
                let prev_depth = depth;
                let was_obj_val = depth == 1
                    && matches!(stack[0], ContainerKind::Object { expect_key: false })
                    && top_key_is_alg;
                if let Some(is_str) = consume_json_value(&mut cur, &mut stack, &mut depth) {
                    if was_obj_val && is_str {
                        has_string_alg = true;
                    }
                    if prev_depth == 1 {
                        top_key_is_alg = false;
                    }
                    if !advance_json_delimiters(&mut cur, &mut stack, &mut depth) {
                        return false;
                    }
                } else {
                    if depth == prev_depth {
                        return false;
                    }
                    if prev_depth == 1 {
                        top_key_is_alg = false;
                    }
                }
            }
        }
    }

    cur.skip_ws();
    cur.pos == cur.bytes.len() && has_string_alg
}

/// Validates a 3-segment base64url JWT whose header decodes to a JSON object with a string `"alg"` field.
#[must_use]
pub fn validate_jwt_header(input: &[u8]) -> Verdict {
    let mut parts = input.split(|&b| b == b'.');
    let (Some(hdr), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Verdict::Fail;
    };

    if !is_valid_base64url(payload) || !is_valid_base64url(sig) {
        return Verdict::Fail;
    }

    let mut hdr_buf = [0u8; 2048];
    let Some(hdr_len) = decode_base64url_into(hdr, &mut hdr_buf) else {
        return Verdict::Fail;
    };
    let hdr_bytes = &hdr_buf[..hdr_len];
    if core::str::from_utf8(hdr_bytes).is_err() {
        return Verdict::Fail;
    }

    if validate_jwt_json_object(hdr_bytes) {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

#[inline]
const fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
const fn is_base64_std_data(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

/// Validates a PEM block with matching `BEGIN`/`END` labels and a valid base64 body.
#[must_use]
pub fn validate_pem_block(input: &[u8]) -> Verdict {
    const BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
    const END_PREFIX: &[u8] = b"-----END ";
    const DASHES: &[u8] = b"-----";

    let mut trimmed = input;
    while let Some(&first) = trimmed.first() {
        if is_ascii_ws(first) {
            trimmed = &trimmed[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = trimmed.last() {
        if is_ascii_ws(last) {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }

    let Some(after_begin) = trimmed.strip_prefix(BEGIN_PREFIX) else {
        return Verdict::Fail;
    };
    let Some(end_label_pos) = after_begin.windows(DASHES.len()).position(|w| w == DASHES) else {
        return Verdict::Fail;
    };
    let label = &after_begin[..end_label_pos];
    if label.is_empty()
        || label.starts_with(b" ")
        || label.ends_with(b" ")
        || !label
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) && b != b'-')
    {
        return Verdict::Fail;
    }

    let after_header_dashes = &after_begin[end_label_pos + DASHES.len()..];
    let body_and_footer = if let Some(rest) = after_header_dashes.strip_prefix(b"\r\n") {
        rest
    } else if let Some(rest) = after_header_dashes.strip_prefix(b"\n") {
        rest
    } else {
        return Verdict::Fail;
    };

    let Some(before_end_dashes) = body_and_footer.strip_suffix(DASHES) else {
        return Verdict::Fail;
    };
    let Some(before_label) = before_end_dashes.strip_suffix(label) else {
        return Verdict::Fail;
    };
    let Some(before_end_prefix) = before_label.strip_suffix(END_PREFIX) else {
        return Verdict::Fail;
    };
    let body = if let Some(rest) = before_end_prefix.strip_suffix(b"\r\n") {
        rest
    } else if let Some(rest) = before_end_prefix.strip_suffix(b"\n") {
        rest
    } else {
        return Verdict::Fail;
    };

    let mut b64_count = 0usize;
    let mut pad_count = 0usize;
    for &b in body {
        if is_ascii_ws(b) {
            continue;
        }
        if b == b'=' {
            pad_count += 1;
            if pad_count > 2 {
                return Verdict::Fail;
            }
            b64_count += 1;
        } else if pad_count == 0 && is_base64_std_data(b) {
            b64_count += 1;
        } else {
            return Verdict::Fail;
        }
    }

    if b64_count > 0 && b64_count % 4 == 0 {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

struct SplitBytes<'a> {
    rest: Option<&'a [u8]>,
    sep: &'a [u8],
}

impl<'a> SplitBytes<'a> {
    fn new(input: &'a [u8], sep: &'a [u8]) -> Self {
        Self {
            rest: Some(input),
            sep,
        }
    }
}

impl<'a> Iterator for SplitBytes<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let cur = self.rest?;
        if let Some(pos) = cur.windows(self.sep.len()).position(|w| w == self.sep) {
            let part = &cur[..pos];
            self.rest = Some(&cur[pos + self.sep.len()..]);
            Some(part)
        } else {
            self.rest = None;
            Some(cur)
        }
    }
}

fn eval_span_selector<F>(
    input: &[u8],
    selector: &SpanSelector,
    negate: bool,
    mut predicate: F,
) -> Verdict
where
    F: FnMut(&[u8]) -> Option<bool>,
{
    match selector {
        SpanSelector::Full => match predicate(input) {
            Some(ok) if ok ^ negate => Verdict::Pass,
            _ => Verdict::Fail,
        },
        SpanSelector::Slice { start, end } => {
            let s = usize::from(*start);
            let e = usize::from(*end);
            if s > e || e > input.len() {
                return Verdict::Fail;
            }
            match predicate(&input[s..e]) {
                Some(ok) if ok ^ negate => Verdict::Pass,
                _ => Verdict::Fail,
            }
        }
        SpanSelector::SplitIndex { sep, index } => {
            if sep.is_empty() {
                return Verdict::Fail;
            }
            let Some(part) = SplitBytes::new(input, sep.as_bytes()).nth(usize::from(*index)) else {
                return Verdict::Fail;
            };
            match predicate(part) {
                Some(ok) if ok ^ negate => Verdict::Pass,
                _ => Verdict::Fail,
            }
        }
        SpanSelector::SplitAll { sep } => {
            if sep.is_empty() {
                return Verdict::Fail;
            }
            let mut count = 0usize;
            for part in SplitBytes::new(input, sep.as_bytes()) {
                count += 1;
                let Some(ok) = predicate(part) else {
                    return Verdict::Fail;
                };
                if !(ok ^ negate) {
                    return Verdict::Fail;
                }
            }
            if count == 0 {
                Verdict::Fail
            } else {
                Verdict::Pass
            }
        }
        SpanSelector::AfterLast { sep } => {
            if sep.is_empty() {
                return Verdict::Fail;
            }
            let sep_bytes = sep.as_bytes();
            let Some(pos) = input.windows(sep_bytes.len()).rposition(|w| w == sep_bytes) else {
                return Verdict::Fail;
            };
            match predicate(&input[pos + sep_bytes.len()..]) {
                Some(ok) if ok ^ negate => Verdict::Pass,
                _ => Verdict::Fail,
            }
        }
    }
}

/// Validates membership of spans selected by `selector` in an [`FstSet`] dictionary.
///
/// Missing-delimiter or out-of-bounds selectors always yield `Verdict::Fail` regardless of `negate`.
/// For `SplitAll`, `negate = false` requires all parts in the set; `negate = true` requires no part in the set.
#[must_use]
pub fn validate_fst_set_member(
    input: &[u8],
    set: &FstSet,
    selector: &SpanSelector,
    negate: bool,
) -> Verdict {
    eval_span_selector(input, selector, negate, |part| Some(set.contains(part)))
}

fn parse_ascii_i64(slice: &[u8]) -> Option<i64> {
    if slice.is_empty() {
        return None;
    }
    let (is_neg, digits) = if slice[0] == b'-' {
        (true, &slice[1..])
    } else {
        (false, slice)
    };
    if digits.is_empty() {
        return None;
    }

    let mut acc = 0i64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        let d = i64::from(b - b'0');
        acc = acc.checked_mul(10)?;
        acc = if is_neg {
            acc.checked_sub(d)?
        } else {
            acc.checked_add(d)?
        };
    }
    Some(acc)
}

/// Validates integer values extracted by `selector` against `[min..=max]` or `allow_values`.
///
/// Unparseable integers or out-of-bounds selectors always yield `Verdict::Fail` regardless of `negate`.
/// For `SplitAll`, `negate = false` requires all parts in range; `negate = true` requires no part in range.
#[must_use]
pub fn validate_numeric_range(
    input: &[u8],
    selector: &SpanSelector,
    min: i64,
    max: i64,
    allow_values: &[i64],
    negate: bool,
) -> Verdict {
    eval_span_selector(input, selector, negate, |part| {
        let v = parse_ascii_i64(part)?;
        let in_bounds = min <= max && (min..=max).contains(&v);
        Some(in_bounds || allow_values.contains(&v))
    })
}

fn parse_separated_date_parts(part: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let sep_pos1 = part.iter().position(|&b| matches!(b, b'-' | b'.' | b'/'))?;
    let sep = part[sep_pos1];
    let rest = &part[sep_pos1 + 1..];
    let sep_pos2 = rest.iter().position(|&b| b == sep)?;
    let seg0 = &part[..sep_pos1];
    let seg1 = &rest[..sep_pos2];
    let seg2 = &rest[sep_pos2 + 1..];
    if seg0.is_empty() || seg1.is_empty() || seg2.is_empty() {
        return None;
    }
    Some((seg0, seg1, seg2))
}

const RU_MONTHS: [(&str, &str, u32); 12] = [
    ("январь", "января", 1),
    ("февраль", "февраля", 2),
    ("март", "марта", 3),
    ("апрель", "апреля", 4),
    ("май", "мая", 5),
    ("июнь", "июня", 6),
    ("июль", "июля", 7),
    ("август", "августа", 8),
    ("сентябрь", "сентября", 9),
    ("октябрь", "октября", 10),
    ("ноябрь", "ноября", 11),
    ("декабрь", "декабря", 12),
];

fn parse_dmy_text_ru(part: &[u8]) -> Option<(u32, u32, u32)> {
    let s = core::str::from_utf8(part).ok()?;
    let bytes = s.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    if !(1..=2).contains(&pos) {
        return None;
    }
    let day = parse_digits_u32(&bytes[..pos])?;
    if !(1..=31).contains(&day) {
        return None;
    }

    let mut ws1 = 0usize;
    for ch in s[pos..].chars() {
        if !ch.is_whitespace() {
            break;
        }
        pos += ch.len_utf8();
        ws1 += 1;
    }
    if ws1 == 0 {
        return None;
    }

    let month_start = pos;
    for ch in s[pos..].chars() {
        if ch.is_whitespace() {
            break;
        }
        pos += ch.len_utf8();
    }
    let month_bytes = &bytes[month_start..pos];
    if month_bytes.is_empty() {
        return None;
    }
    let month = RU_MONTHS.iter().find_map(|&(nom, genitive, m)| {
        (eq_ignore_unicode_case(month_bytes, nom.as_bytes())
            || eq_ignore_unicode_case(month_bytes, genitive.as_bytes()))
        .then_some(m)
    })?;

    let mut ws2 = 0usize;
    for ch in s[pos..].chars() {
        if !ch.is_whitespace() {
            break;
        }
        pos += ch.len_utf8();
        ws2 += 1;
    }
    if ws2 == 0 {
        return None;
    }

    if bytes.len().saturating_sub(pos) < 4 || !bytes[pos..pos + 4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if bytes.get(pos + 4).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let year = parse_digits_u32(&bytes[pos..pos + 4])?;
    pos += 4;

    let rest = &s[pos..];
    if !rest.is_empty() {
        let sfx = rest.trim_start();
        if sfx.is_empty() {
            return None;
        }
        let sfx_bytes = sfx.as_bytes();
        if !(eq_ignore_unicode_case(sfx_bytes, "г.".as_bytes())
            || eq_ignore_unicode_case(sfx_bytes, "г".as_bytes())
            || eq_ignore_unicode_case(sfx_bytes, "года".as_bytes()))
        {
            return None;
        }
    }

    Some((year, month, day))
}

fn parse_date_by_order(part: &[u8], format: DateOrder) -> Option<(u32, u32, u32)> {
    let (year, month, day) = if format == DateOrder::DmyTextRu {
        parse_dmy_text_ru(part)?
    } else if part.len() == 8 && part.iter().all(u8::is_ascii_digit) {
        match format {
            DateOrder::Ymd => (
                parse_digits_u32(&part[0..4])?,
                parse_digits_u32(&part[4..6])?,
                parse_digits_u32(&part[6..8])?,
            ),
            DateOrder::Dmy => (
                parse_digits_u32(&part[4..8])?,
                parse_digits_u32(&part[2..4])?,
                parse_digits_u32(&part[0..2])?,
            ),
            DateOrder::Mdy => (
                parse_digits_u32(&part[4..8])?,
                parse_digits_u32(&part[0..2])?,
                parse_digits_u32(&part[2..4])?,
            ),
            DateOrder::DmyTextRu => unreachable!(),
        }
    } else {
        let (seg0, seg1, seg2) = parse_separated_date_parts(part)?;
        match format {
            DateOrder::Ymd => {
                if seg0.len() != 4
                    || !(1..=2).contains(&seg1.len())
                    || !(1..=2).contains(&seg2.len())
                {
                    return None;
                }
                (
                    parse_digits_u32(seg0)?,
                    parse_digits_u32(seg1)?,
                    parse_digits_u32(seg2)?,
                )
            }
            DateOrder::Dmy => {
                if !(1..=2).contains(&seg0.len())
                    || !(1..=2).contains(&seg1.len())
                    || seg2.len() != 4
                {
                    return None;
                }
                (
                    parse_digits_u32(seg2)?,
                    parse_digits_u32(seg1)?,
                    parse_digits_u32(seg0)?,
                )
            }
            DateOrder::Mdy => {
                if !(1..=2).contains(&seg0.len())
                    || !(1..=2).contains(&seg1.len())
                    || seg2.len() != 4
                {
                    return None;
                }
                (
                    parse_digits_u32(seg2)?,
                    parse_digits_u32(seg0)?,
                    parse_digits_u32(seg1)?,
                )
            }
            DateOrder::DmyTextRu => unreachable!(),
        }
    };

    if year == 0 || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if (1..=max_day).contains(&day) {
        Some((year, month, day))
    } else {
        None
    }
}

/// Validates Gregorian calendar dates extracted by `selector` and checks `min_year..=max_year`.
///
/// Invalid formats or invalid calendar dates (e.g. `2024-02-30`) always yield `Verdict::Fail`
/// regardless of `negate`. When `negate = true`, valid calendar dates outside `min_year..=max_year` pass.
#[must_use]
pub fn validate_calendar_date_range(
    input: &[u8],
    selector: &SpanSelector,
    format: DateOrder,
    min_year: u16,
    max_year: u16,
    negate: bool,
) -> Verdict {
    eval_span_selector(input, selector, negate, |part| {
        let (year, _month, _day) = parse_date_by_order(part, format)?;
        Some(min_year <= max_year && (u32::from(min_year)..=u32::from(max_year)).contains(&year))
    })
}

struct LowercaseUtf8Bytes<'a> {
    chars: core::str::Chars<'a>,
    lower: Option<core::char::ToLowercase>,
    buf: [u8; 4],
    buf_pos: usize,
    buf_len: usize,
}

impl<'a> LowercaseUtf8Bytes<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            chars: s.chars(),
            lower: None,
            buf: [0u8; 4],
            buf_pos: 0,
            buf_len: 0,
        }
    }
}

impl Iterator for LowercaseUtf8Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.buf_pos < self.buf_len {
                let b = self.buf[self.buf_pos];
                self.buf_pos += 1;
                return Some(b);
            }
            if let Some(ref mut lower) = self.lower {
                if let Some(lc) = lower.next() {
                    let encoded = lc.encode_utf8(&mut self.buf);
                    self.buf_len = encoded.len();
                    self.buf_pos = 0;
                    continue;
                }
                self.lower = None;
            }
            let ch = self.chars.next()?;
            self.lower = Some(ch.to_lowercase());
        }
    }
}

fn for_each_ws_token<'a>(input: &'a [u8], mut f: impl FnMut(usize, &'a [u8])) {
    if let Ok(s) = core::str::from_utf8(input) {
        for (idx, tok) in s.split_whitespace().enumerate() {
            f(idx, tok.as_bytes());
        }
    } else {
        for (idx, tok) in input
            .split(u8::is_ascii_whitespace)
            .filter(|t| !t.is_empty())
            .enumerate()
        {
            f(idx, tok);
        }
    }
}

fn probe_fst_token(set: &FstSet, tok: &[u8], case_fold: bool) -> bool {
    if case_fold {
        if tok.is_ascii() {
            set.contains_iter(tok.iter().map(u8::to_ascii_lowercase))
        } else if let Ok(s) = core::str::from_utf8(tok) {
            set.contains_iter(LowercaseUtf8Bytes::new(s))
        } else {
            set.contains_iter(tok.iter().map(u8::to_ascii_lowercase))
        }
    } else {
        set.contains(tok)
    }
}

fn strip_ascii_punctuation_bytes(tok: &[u8]) -> &[u8] {
    if let Ok(s) = core::str::from_utf8(tok) {
        s.trim_matches(|ch: char| ch.is_ascii_punctuation())
            .as_bytes()
    } else {
        let mut start = 0usize;
        let mut end = tok.len();
        while start < end && tok[start].is_ascii_punctuation() {
            start += 1;
        }
        while end > start && tok[end - 1].is_ascii_punctuation() {
            end -= 1;
        }
        &tok[start..end]
    }
}

fn token_matches_fst(
    set: &FstSet,
    raw_tok: &[u8],
    match_mode: TokenMatchMode,
    case_fold: bool,
    strip_punctuation: bool,
    split_hyphenated: bool,
) -> bool {
    let tok = if strip_punctuation {
        strip_ascii_punctuation_bytes(raw_tok)
    } else {
        raw_tok
    };
    if tok.is_empty() {
        return false;
    }
    let whole_hit = probe_fst_token(set, tok, case_fold);
    if !split_hyphenated || !tok.contains(&b'-') {
        return whole_hit;
    }

    match match_mode {
        TokenMatchMode::None => {
            whole_hit
                || tok
                    .split(|&b| b == b'-')
                    .any(|part| !part.is_empty() && probe_fst_token(set, part, case_fold))
        }
        TokenMatchMode::All | TokenMatchMode::Any => {
            if whole_hit {
                return true;
            }
            let mut part_count = 0usize;
            for part in tok.split(|&b| b == b'-') {
                if part.is_empty() || !probe_fst_token(set, part, case_fold) {
                    return false;
                }
                part_count += 1;
            }
            part_count >= 2
        }
    }
}

/// Validates whitespace-delimited tokens against an [`FstSet`] dictionary without heap allocations.
#[must_use]
pub fn validate_token_set(
    input: &[u8],
    set: &FstSet,
    match_mode: TokenMatchMode,
    token_indices: &[u8],
    case_fold: bool,
) -> Verdict {
    validate_token_set_ext(
        input,
        set,
        match_mode,
        token_indices,
        case_fold,
        false,
        false,
        None,
    )
}

/// Validates whitespace-delimited tokens against an [`FstSet`] dictionary with optional
/// punctuation stripping, hyphenated splitting, and required trailing comma enforcement.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn validate_token_set_ext(
    input: &[u8],
    set: &FstSet,
    match_mode: TokenMatchMode,
    token_indices: &[u8],
    case_fold: bool,
    strip_punctuation: bool,
    split_hyphenated: bool,
    require_comma_after: Option<u8>,
) -> Verdict {
    let mut total_tokens = 0usize;
    let mut selected_count = 0usize;
    let mut hits = 0usize;
    let mut misses = 0usize;
    let mut comma_failed = false;

    for_each_ws_token(input, |idx, tok| {
        total_tokens += 1;
        if let Some(req_idx) = require_comma_after
            && idx == usize::from(req_idx)
            && !tok.ends_with(b",")
        {
            comma_failed = true;
        }
        let is_selected = if token_indices.is_empty() {
            true
        } else {
            u8::try_from(idx).is_ok_and(|i| token_indices.contains(&i))
        };
        if !is_selected {
            return;
        }
        selected_count += 1;
        let matched = token_matches_fst(
            set,
            tok,
            match_mode,
            case_fold,
            strip_punctuation,
            split_hyphenated,
        );
        if matched {
            hits += 1;
        } else {
            misses += 1;
        }
    });

    if comma_failed
        || require_comma_after.is_some_and(|req_idx| usize::from(req_idx) >= total_tokens)
    {
        return Verdict::Fail;
    }

    if total_tokens == 0 || selected_count == 0 {
        return Verdict::Fail;
    }
    if let Some(&max_idx) = token_indices.iter().max()
        && usize::from(max_idx) >= total_tokens
    {
        return Verdict::Fail;
    }

    let ok = match match_mode {
        TokenMatchMode::All => misses == 0,
        TokenMatchMode::Any => hits > 0,
        TokenMatchMode::None => hits == 0,
    };
    if ok { Verdict::Pass } else { Verdict::Fail }
}

fn eq_ignore_unicode_case(a: &[u8], b: &[u8]) -> bool {
    match (core::str::from_utf8(a), core::str::from_utf8(b)) {
        (Ok(sa), Ok(sb)) => sa
            .chars()
            .flat_map(char::to_lowercase)
            .eq(sb.chars().flat_map(char::to_lowercase)),
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// Validates whitespace-delimited token counts and case-insensitive token uniqueness.
#[must_use]
pub fn validate_token_stats(
    input: &[u8],
    min_tokens: u8,
    max_tokens: u8,
    min_unique_tokens: u8,
) -> Verdict {
    if min_tokens > max_tokens {
        return Verdict::Fail;
    }

    let max_t = usize::from(max_tokens);
    let min_t = usize::from(min_tokens);
    let min_u = usize::from(min_unique_tokens);

    let mut tokens: [&[u8]; 255] = [b""; 255];
    let mut total_tokens = 0usize;

    if let Ok(s) = core::str::from_utf8(input) {
        for tok in s.split_whitespace() {
            if total_tokens >= max_t {
                return Verdict::Fail;
            }
            tokens[total_tokens] = tok.as_bytes();
            total_tokens += 1;
        }
    } else {
        for tok in input
            .split(u8::is_ascii_whitespace)
            .filter(|t| !t.is_empty())
        {
            if total_tokens >= max_t {
                return Verdict::Fail;
            }
            tokens[total_tokens] = tok;
            total_tokens += 1;
        }
    }

    if total_tokens < min_t || total_tokens < min_u {
        return Verdict::Fail;
    }

    if min_u == 0 {
        return Verdict::Pass;
    }

    let active = &tokens[..total_tokens];
    let mut unique_tokens = 0usize;
    for (i, &tok_i) in active.iter().enumerate() {
        if !active[..i]
            .iter()
            .any(|&prev| eq_ignore_unicode_case(tok_i, prev))
        {
            unique_tokens += 1;
            if unique_tokens >= min_u {
                return Verdict::Pass;
            }
        }
    }
    Verdict::Fail
}

#[inline(never)]
fn non_ascii_char_stats(text: &str) -> Option<(usize, u32)> {
    const TABLE_CAP: usize = 4096;
    const MASK: usize = TABLE_CAP - 1;

    let mut keys = [0u32; TABLE_CAP];
    let mut counts = [0u32; TABLE_CAP];
    let mut used = 0usize;
    let mut max_count = 0u32;

    for ch in text.chars() {
        let cp = ch as u32;
        if cp < 128 {
            continue;
        }
        let mut idx = (cp.wrapping_mul(0x9e37_79b9) as usize) & MASK;
        loop {
            if keys[idx] == cp {
                counts[idx] += 1;
                max_count = max_count.max(counts[idx]);
                break;
            }
            if keys[idx] == 0 {
                if used >= TABLE_CAP - (TABLE_CAP / 4) {
                    return None;
                }
                keys[idx] = cp;
                counts[idx] = 1;
                used += 1;
                max_count = max_count.max(1);
                break;
            }
            idx = (idx + 1) & MASK;
        }
    }

    Some((used, max_count))
}

fn is_palindrome_utf8_or_bytes(input: &[u8]) -> bool {
    if let Ok(s) = core::str::from_utf8(input) {
        s.chars().eq(s.chars().rev())
    } else {
        input.iter().eq(input.iter().rev())
    }
}

fn has_periodic_repetition(input: &[u8], total_chars: usize, max_period: u8) -> bool {
    let max_p = usize::from(max_period);
    if let Ok(s) = core::str::from_utf8(input) {
        for p in 1..=max_p {
            if total_chars >= 2 * p && s.chars().skip(p).zip(s.chars()).all(|(a, b)| a == b) {
                return true;
            }
        }
    } else {
        for p in 1..=max_p {
            if total_chars >= 2 * p && input.iter().skip(p).zip(input.iter()).all(|(a, b)| a == b) {
                return true;
            }
        }
    }
    false
}

#[inline(never)]
fn non_ascii_unique_and_max(input: &[u8]) -> Option<(usize, u32)> {
    let Ok(s) = core::str::from_utf8(input) else {
        let mut hi_counts = [0u32; 128];
        let mut unique = 0usize;
        let mut max_count = 0u32;
        for &b in input {
            if b >= 128 {
                let slot = &mut hi_counts[usize::from(b - 128)];
                if *slot == 0 {
                    unique += 1;
                }
                *slot += 1;
                max_count = max_count.max(*slot);
            }
        }
        return Some((unique, max_count));
    };
    non_ascii_char_stats(s)
}

/// Validates structural quality constraints (uniqueness, repeats, zero ratio, periodicity, palindrome, digits/letters).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn validate_sequence_quality(
    input: &[u8],
    min_unique_chars: Option<u8>,
    max_same_char_count: Option<u8>,
    max_zero_ratio_bp: Option<u16>,
    reject_periodic_max_period: Option<u8>,
    reject_palindrome: bool,
    min_digits: Option<u8>,
    min_letters: Option<u8>,
) -> Verdict {
    if input.is_empty() {
        return Verdict::Fail;
    }

    let need_freq = min_unique_chars.is_some() || max_same_char_count.is_some();
    let mut ascii_counts = [0u32; 128];
    let mut unique_ascii = 0usize;
    let mut max_count = 0u32;
    let mut has_non_ascii = false;

    let mut total_chars = 0usize;
    let mut zero_count = 0usize;
    let mut digit_count = 0usize;
    let mut letter_count = 0usize;

    let mut record_cp = |cp: u32, is_digit: bool, is_letter: bool| {
        total_chars += 1;
        zero_count += usize::from(cp == u32::from(b'0'));
        digit_count += usize::from(is_digit);
        letter_count += usize::from(is_letter);
        if need_freq {
            if cp < 128 {
                let slot = &mut ascii_counts[cp as usize];
                if *slot == 0 {
                    unique_ascii += 1;
                }
                *slot += 1;
                max_count = max_count.max(*slot);
            } else {
                has_non_ascii = true;
            }
        }
    };

    if let Ok(s) = core::str::from_utf8(input) {
        for ch in s.chars() {
            record_cp(ch as u32, ch.is_ascii_digit(), ch.is_alphabetic());
        }
    } else {
        for &b in input {
            record_cp(u32::from(b), b.is_ascii_digit(), b.is_ascii_alphabetic());
        }
    }

    if total_chars == 0
        || min_digits.is_some_and(|n| digit_count < usize::from(n))
        || min_letters.is_some_and(|n| letter_count < usize::from(n))
        || max_zero_ratio_bp
            .is_some_and(|bp| (zero_count as u64) * 10_000 > u64::from(bp) * (total_chars as u64))
    {
        return Verdict::Fail;
    }

    if need_freq {
        let mut total_unique = unique_ascii;
        if has_non_ascii {
            let Some((extra_unique, extra_max)) = non_ascii_unique_and_max(input) else {
                return Verdict::Fail;
            };
            total_unique += extra_unique;
            max_count = max_count.max(extra_max);
        }
        if min_unique_chars.is_some_and(|n| total_unique < usize::from(n))
            || max_same_char_count.is_some_and(|n| max_count > u32::from(n))
        {
            return Verdict::Fail;
        }
    }

    check_seq_patterns(
        input,
        total_chars,
        reject_palindrome,
        reject_periodic_max_period,
    )
}

fn check_seq_patterns(
    input: &[u8],
    total_chars: usize,
    reject_palindrome: bool,
    reject_periodic_max_period: Option<u8>,
) -> Verdict {
    if reject_palindrome && is_palindrome_utf8_or_bytes(input) {
        return Verdict::Fail;
    }
    if let Some(max_period) = reject_periodic_max_period
        && max_period > 0
        && has_periodic_repetition(input, total_chars, max_period)
    {
        return Verdict::Fail;
    }
    Verdict::Pass
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn starts_with_ascii_ci(haystack: &[u8], prefix_lower: &[u8]) -> bool {
    haystack
        .get(..prefix_lower.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix_lower))
}

fn contains_wrapped_delim(input: &[u8], open: &[u8], close: &[u8]) -> bool {
    let Some(start) = input.windows(open.len()).position(|w| w == open) else {
        return false;
    };
    let rest = &input[start + open.len()..];
    rest.windows(close.len()).any(|w| w == close)
}

fn is_placeholder_secret(input: &[u8]) -> bool {
    if input.is_empty() {
        return true;
    }

    // Masked dummy strings such as "****", "xxxx", "????", "••••".
    if let Ok(s) = core::str::from_utf8(input) {
        if s.chars().all(|ch| {
            matches!(
                ch,
                '*' | 'x' | 'X' | '?' | '\u{2022}' | '\u{25cf}' | '\u{00b7}'
            )
        }) {
            return true;
        }
    } else if input
        .iter()
        .all(|&b| matches!(b, b'*' | b'x' | b'X' | b'?'))
    {
        return true;
    }

    // Template placeholders: ${...}, {{...}}, <...>
    if contains_wrapped_delim(input, b"${", b"}")
        || contains_wrapped_delim(input, b"{{", b"}}")
        || (input.len() >= 3 && input.starts_with(b"<") && input.ends_with(b">"))
    {
        return true;
    }

    // Exact dummy literals (case-insensitive)
    if input.eq_ignore_ascii_case(b"null")
        || input.eq_ignore_ascii_case(b"none")
        || input.eq_ignore_ascii_case(b"true")
        || input.eq_ignore_ascii_case(b"false")
    {
        return true;
    }

    // Prefix dummy forms
    if starts_with_ascii_ci(input, b"your_") || starts_with_ascii_ci(input, b"your-") {
        return true;
    }

    // Substring dummy keywords
    contains_ascii_ci(input, b"changeme")
        || contains_ascii_ci(input, b"example")
        || contains_ascii_ci(input, b"password")
        || contains_ascii_ci(input, b"passwd")
        || contains_ascii_ci(input, b"secret")
        || contains_ascii_ci(input, b"placeholder")
}

/// Validates secret quality: character class diversity, optional Shannon entropy (`bits_per_char * 1000`),
/// and optional rejection of common placeholder/mask values.
#[must_use]
pub fn validate_secret_quality(
    input: &[u8],
    min_char_classes: u8,
    min_entropy_bp: Option<u16>,
    reject_placeholders: bool,
) -> Verdict {
    if input.is_empty() || min_char_classes > 4 {
        return Verdict::Fail;
    }
    if reject_placeholders && is_placeholder_secret(input) {
        return Verdict::Fail;
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;

    if let Ok(s) = core::str::from_utf8(input) {
        for ch in s.chars() {
            if ch.is_ascii_digit() {
                has_digit = true;
            } else if ch.is_lowercase() {
                has_lower = true;
            } else if ch.is_uppercase() {
                has_upper = true;
            } else {
                has_symbol = true;
            }
        }
    } else {
        for &b in input {
            if b.is_ascii_digit() {
                has_digit = true;
            } else if b.is_ascii_lowercase() {
                has_lower = true;
            } else if b.is_ascii_uppercase() {
                has_upper = true;
            } else {
                has_symbol = true;
            }
        }
    }

    let classes =
        u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_symbol);
    if classes < min_char_classes {
        return Verdict::Fail;
    }

    if let Some(min_bp) = min_entropy_bp {
        let Some(entropy) = shannon_entropy_bits_per_char(input) else {
            return Verdict::Fail;
        };
        if entropy * 1000.0 < f64::from(min_bp) {
            return Verdict::Fail;
        }
    }

    Verdict::Pass
}
