//! Zero-allocation structural and statistical validators.

use crate::Verdict;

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
    if input.is_empty() || min_bits_per_char.is_nan() {
        return Verdict::Fail;
    }
    let Ok(text) = core::str::from_utf8(input) else {
        return Verdict::Fail;
    };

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
        return Verdict::Fail;
    }

    let mut weighted_sum = 0.0f64;
    for &cnt in &ascii_counts {
        if cnt > 0 {
            let c = f64::from(cnt);
            weighted_sum += c * libm::log2(c);
        }
    }

    if has_non_ascii {
        let Some(extra) = non_ascii_weighted_sum(text) else {
            return Verdict::Fail;
        };
        weighted_sum += extra;
    }

    let n = f64::from(total);
    let entropy = (libm::log2(n) - weighted_sum / n).max(0.0);
    if entropy >= f64::from(min_bits_per_char) {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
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
