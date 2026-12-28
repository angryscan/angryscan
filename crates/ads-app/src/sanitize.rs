//! Linear-time sanitizer for error and diagnostic detail strings.
//!
//! Redacts PEM private keys, HTTP authorization/API-key/cookie headers, standalone
//! Bearer tokens, JSON/TOML/`key=value` secret pairs, and embedded URI/DSN credentials
//! without regex backtracking or external dependencies.
//!
//! # Design Invariant (Fail-Closed)
//!
//! [`sanitize_error_or_detail_text`] is intended for human-readable error and diagnostic
//! text. When input has ambiguous or truncated quoting/syntax or uses an unknown
//! `Authorization` scheme, redaction prioritizes fail-closed behavior: preventing secret
//! leakage takes precedence over preserving syntactic validity of an outer wrapper.

use std::borrow::Cow;

use ads_types::sanitize_uri;

const REDACTED: &str = "[REDACTED]";
const REDACTED_PEM: &str = "[REDACTED_PEM]";
const MAX_SENSITIVE_KEY_LEN: usize = 32;

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "secret",
    "client_secret",
    "aws_secret_access_key",
    "db_password",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "session_token",
    "api_key",
    "apikey",
    "x-api-key",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "private_key",
    "sharedaccesskey",
    "accountkey",
    "sas",
    "signature",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
];

const SINGLE_TOKEN_AUTH_SCHEMES: &[&str] = &[
    "bearer",
    "basic",
    "token",
    "apikey",
    "api-key",
    "oauth",
    "negotiate",
    "ntlm",
    "dpop",
    "bot",
    "hoba",
    "mutual",
    "vapid",
];

const LINE_AUTH_SCHEMES: &[&str] = &[
    "digest",
    "aws4-hmac-sha256",
    "hmac",
    "hawk",
    "sigv4",
    "scram-sha-256",
];

/// Sanitizes error messages and diagnostic details before exposing them to UI/IPC/logs.
///
/// Redacts:
/// 1. PEM private key blocks (multiline, single-line, and truncated/unclosed) -> `[REDACTED_PEM]`.
/// 2. HTTP `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Cookie`, `Set-Cookie` headers and standalone `Bearer` tokens.
/// 3. Leading and embedded `scheme://` URIs via [`ads_types::sanitize_uri`] (preserving
///    `file://` and `stdin://` URIs outside sensitive key values).
/// 4. JSON, TOML, and DSN `key=value` pairs for sensitive keys (preserving quotes and delimiters).
#[must_use]
pub fn sanitize_error_or_detail_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let pass1 = redact_pem_private_keys(input);
    let pass2 = redact_http_headers_and_bearer(pass1.as_ref());
    let pass3 = sanitize_uris(pass2.as_ref());
    redact_kv_and_json_secrets(&pass3).into_owned()
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_uri_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_token_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'' | b'>' | b'\r' | b'\n'
        )
}

fn is_unquoted_kv_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b';' | b',' | b'}' | b']' | b'"' | b'\'')
}

const SENSITIVE_DSN_EXTRA_KEYS: &[&str] = &["auth", "sig", "key"];

fn is_sensitive_key(key: &str) -> bool {
    SENSITIVE_KEYS
        .iter()
        .any(|candidate| key.eq_ignore_ascii_case(candidate))
}

fn is_sensitive_eq_key(key: &str) -> bool {
    is_sensitive_key(key)
        || SENSITIVE_DSN_EXTRA_KEYS
            .iter()
            .any(|candidate| key.eq_ignore_ascii_case(candidate))
}

fn starts_with_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    haystack.len() >= needle.len()
        && haystack.as_bytes()[..needle.len()].eq_ignore_ascii_case(needle.as_bytes())
}

fn find_ascii_ignore_case(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn push_replacement(
    out: &mut Option<String>,
    copied_until: &mut usize,
    source: &str,
    start: usize,
    end: usize,
    replacement: &str,
) {
    let buf = out.get_or_insert_with(|| String::with_capacity(source.len()));
    buf.push_str(&source[*copied_until..start]);
    buf.push_str(replacement);
    *copied_until = end;
}

fn finish_cow(source: &str, out: Option<String>, copied_until: usize) -> Cow<'_, str> {
    match out {
        None => Cow::Borrowed(source),
        Some(mut buf) => {
            buf.push_str(&source[copied_until..]);
            Cow::Owned(buf)
        }
    }
}

/// Parses a `-----BEGIN <label>-----` or `-----END <label>-----` PEM marker starting at `pos`
/// whose label contains `PRIVATE KEY` (ASCII case-insensitive). Returns the byte offset
/// immediately after the closing `-----`.
fn match_pem_private_key_marker(input: &str, pos: usize, prefix: &str) -> Option<usize> {
    let rest = &input[pos..];
    if !starts_with_ascii_ignore_case(rest, prefix) {
        return None;
    }
    let after_prefix = &rest[prefix.len()..];
    let mut line_end = after_prefix
        .find(['\r', '\n'])
        .unwrap_or(after_prefix.len())
        .min(128);
    while !after_prefix.is_char_boundary(line_end) {
        line_end -= 1;
    }
    let line_slice = &after_prefix[..line_end];
    let close_rel = line_slice.find("-----")?;
    let label = &line_slice[..close_rel];
    find_ascii_ignore_case(label, "private key")?;
    Some(pos + prefix.len() + close_rel + 5)
}

fn redact_pem_private_keys(input: &str) -> Cow<'_, str> {
    if find_ascii_ignore_case(input, "-----begin ").is_none() {
        return Cow::Borrowed(input);
    }

    let mut out = None;
    let mut copied_until = 0;
    let mut cursor = 0;

    while let Some(rel) = find_ascii_ignore_case(&input[cursor..], "-----begin ") {
        let begin_pos = cursor + rel;
        let Some(header_end) = match_pem_private_key_marker(input, begin_pos, "-----begin ") else {
            cursor = begin_pos + "-----begin ".len();
            continue;
        };

        let mut search_pos = header_end;
        let mut block_end = None;
        while let Some(end_rel) = find_ascii_ignore_case(&input[search_pos..], "-----end ") {
            let end_pos = search_pos + end_rel;
            if let Some(marker_end) = match_pem_private_key_marker(input, end_pos, "-----end ") {
                block_end = Some(marker_end);
                break;
            }
            search_pos = end_pos + "-----end ".len();
        }

        let replace_end = block_end.unwrap_or(input.len());
        push_replacement(
            &mut out,
            &mut copied_until,
            input,
            begin_pos,
            replace_end,
            REDACTED_PEM,
        );
        cursor = replace_end;
    }

    finish_cow(input, out, copied_until)
}

fn skip_horizontal_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i
}

fn starts_with_redacted(bytes: &[u8], pos: usize) -> bool {
    bytes[pos..].starts_with(REDACTED.as_bytes())
}

fn scan_token_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if starts_with_redacted(bytes, i) {
            i += REDACTED.len();
            continue;
        }
        if is_token_delimiter(bytes[i]) {
            break;
        }
        i += 1;
    }
    i
}

fn scan_line_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn scan_inline_quoted_end(input: &str, open_pos: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let quote = bytes[open_pos];
    let len = bytes.len();
    let mut i = open_pos + 1;
    while i < len && !matches!(bytes[i], b'\r' | b'\n') {
        if bytes[i] == b'\\' {
            i += 1;
            if i < len && !matches!(bytes[i], b'\r' | b'\n') {
                let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
            continue;
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn count_preceding_backslashes(bytes: &[u8], min_pos: usize, quote_pos: usize) -> usize {
    let mut count = 0;
    let mut idx = quote_pos;
    while idx > min_pos && bytes[idx - 1] == b'\\' {
        count += 1;
        idx -= 1;
    }
    count
}

fn scan_inline_json_escaped_quoted_end(input: &str, open_pos: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let content_start = open_pos + 2;
    let mut i = content_start;
    while i < len && !matches!(bytes[i], b'\r' | b'\n') {
        if bytes[i] == b'"' {
            let bs_count = count_preceding_backslashes(bytes, content_start, i);
            if bs_count % 2 == 0 {
                // Outer unescaped JSON quote: inner escaped string was truncated.
                return None;
            }
            if bs_count % 4 == 1 {
                // Closing `\"` (or `\\\\\"`, ...) of the inner escaped string.
                return Some(i + 1);
            }
            // `bs_count % 4 == 3` (`\\\"`, ...): escaped quote inside the inner value.
        }
        i += 1;
    }
    None
}

fn scan_json_escaped_double_quoted_content(input: &str, open_pos: usize) -> (usize, usize, usize) {
    let content_start = open_pos + 2;
    if let Some(quote_end) = scan_inline_json_escaped_quoted_end(input, open_pos) {
        return (content_start, quote_end - 2, quote_end);
    }
    let bytes = input.as_bytes();
    let mut i = content_start;
    while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n') {
        if bytes[i] == b'"' && count_preceding_backslashes(bytes, content_start, i) % 2 == 0 {
            break;
        }
        i += 1;
    }
    (content_start, i, i)
}

fn redact_single_token_or_quoted(
    input: &str,
    start: usize,
    out: &mut Option<String>,
    copied_until: &mut usize,
) -> usize {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if start >= len {
        return start;
    }

    if bytes[start] == b'"' || bytes[start] == b'\'' {
        if let Some(quote_end) = scan_inline_quoted_end(input, start) {
            let content_start = start + 1;
            let content_end = quote_end - 1;
            if content_end > content_start && &input[content_start..content_end] != REDACTED {
                push_replacement(
                    out,
                    copied_until,
                    input,
                    content_start,
                    content_end,
                    REDACTED,
                );
            }
            return quote_end;
        }
        // Fail-closed to end of line on unclosed quote.
        let line_end = scan_line_end(bytes, start + 1);
        if line_end > start + 1 && &input[start + 1..line_end] != REDACTED {
            push_replacement(out, copied_until, input, start + 1, line_end, REDACTED);
        }
        return line_end;
    }

    if bytes[start] == b'\\' && start + 1 < len && bytes[start + 1] == b'"' {
        let (content_start, content_end, next_pos) =
            scan_json_escaped_double_quoted_content(input, start);
        if content_end > content_start && &input[content_start..content_end] != REDACTED {
            push_replacement(
                out,
                copied_until,
                input,
                content_start,
                content_end,
                REDACTED,
            );
        }
        return next_pos;
    }

    let tok_end = scan_token_end(bytes, start);
    if tok_end > start && &input[start..tok_end] != REDACTED {
        push_replacement(out, copied_until, input, start, tok_end, REDACTED);
    }
    tok_end
}

fn redact_authorization_value(
    input: &str,
    after_colon: usize,
    out: &mut Option<String>,
    copied_until: &mut usize,
) -> usize {
    let bytes = input.as_bytes();
    let val_start = skip_horizontal_ws(bytes, after_colon);
    if val_start >= bytes.len() || matches!(bytes[val_start], b'\r' | b'\n') {
        return val_start;
    }
    let tok1_end = scan_token_end(bytes, val_start);
    if tok1_end > val_start {
        let tok1 = &input[val_start..tok1_end];
        if SINGLE_TOKEN_AUTH_SCHEMES
            .iter()
            .any(|scheme| tok1.eq_ignore_ascii_case(scheme))
        {
            let tok2_start = skip_horizontal_ws(bytes, tok1_end);
            let tok2_end = redact_single_token_or_quoted(input, tok2_start, out, copied_until);
            return tok2_end.max(tok1_end);
        }
        if LINE_AUTH_SCHEMES
            .iter()
            .any(|scheme| tok1.eq_ignore_ascii_case(scheme))
        {
            let param_start = skip_horizontal_ws(bytes, tok1_end);
            let param_end = scan_line_end(bytes, param_start);
            if param_end > param_start && &input[param_start..param_end] != REDACTED {
                push_replacement(out, copied_until, input, param_start, param_end, REDACTED);
            }
            return param_end.max(tok1_end);
        }
    }

    // Fail-closed to end of line for quoted values, unknown schemes, or raw header tokens.
    let val_end = scan_line_end(bytes, val_start);
    if val_end > val_start && &input[val_start..val_end] != REDACTED {
        push_replacement(out, copied_until, input, val_start, val_end, REDACTED);
    }
    val_end
}

fn redact_http_headers_and_bearer(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = None;
    let mut copied_until = 0;
    let mut i = 0;

    while i < len {
        if !bytes[i].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let at_word_boundary = i == 0 || !is_ident_char(bytes[i - 1]);
        if !at_word_boundary {
            i += 1;
            continue;
        }

        let rest = &input[i..];

        if starts_with_ascii_ignore_case(rest, "authorization:") {
            i = redact_authorization_value(
                input,
                i + "authorization:".len(),
                &mut out,
                &mut copied_until,
            );
            continue;
        }

        if starts_with_ascii_ignore_case(rest, "proxy-authorization:") {
            i = redact_authorization_value(
                input,
                i + "proxy-authorization:".len(),
                &mut out,
                &mut copied_until,
            );
            continue;
        }

        if starts_with_ascii_ignore_case(rest, "x-api-key:") {
            let after_colon = i + "x-api-key:".len();
            let val_start = skip_horizontal_ws(bytes, after_colon);
            let val_end =
                redact_single_token_or_quoted(input, val_start, &mut out, &mut copied_until);
            i = val_end.max(after_colon);
            continue;
        }

        let cookie_header_len = if starts_with_ascii_ignore_case(rest, "set-cookie:") {
            Some("set-cookie:".len())
        } else if starts_with_ascii_ignore_case(rest, "cookie:") {
            Some("cookie:".len())
        } else {
            None
        };
        if let Some(header_len) = cookie_header_len {
            let after_colon = i + header_len;
            let val_start = skip_horizontal_ws(bytes, after_colon);
            let val_end = scan_line_end(bytes, val_start);
            if val_end > val_start && &input[val_start..val_end] != REDACTED {
                push_replacement(
                    &mut out,
                    &mut copied_until,
                    input,
                    val_start,
                    val_end,
                    REDACTED,
                );
            }
            i = val_end.max(after_colon);
            continue;
        }

        if starts_with_ascii_ignore_case(rest, "bearer") {
            let after_bearer = i + "bearer".len();
            if after_bearer < len && matches!(bytes[after_bearer], b' ' | b'\t') {
                let tok_start = skip_horizontal_ws(bytes, after_bearer);
                let tok_end =
                    redact_single_token_or_quoted(input, tok_start, &mut out, &mut copied_until);
                i = tok_end.max(after_bearer);
                continue;
            }
        }

        i += 1;
    }

    finish_cow(input, out, copied_until)
}

fn scan_escaped_quoted_content(
    input: &str,
    open_quote_pos: usize,
    quote: u8,
    allow_doubled_quote: bool,
) -> (usize, usize, usize) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let content_start = open_quote_pos + 1;
    let mut i = content_start;

    while i < len && !matches!(bytes[i], b'\r' | b'\n') {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            if i < len && !matches!(bytes[i], b'\r' | b'\n') {
                let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
            continue;
        }
        if b == quote {
            if allow_doubled_quote && i + 1 < len && bytes[i + 1] == quote {
                i += 2;
                continue;
            }
            return (content_start, i, i + 1);
        }
        i += 1;
    }

    (content_start, i, i)
}

fn scan_triple_quoted_content(
    input: &str,
    open_pos: usize,
    quote: u8,
    allow_escapes: bool,
) -> (usize, usize, usize) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let content_start = open_pos + 3;
    let mut i = content_start;

    while i < len {
        if allow_escapes && bytes[i] == b'\\' {
            i += 1;
            if i < len {
                let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
            continue;
        }
        if i + 2 < len && bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote {
            return (content_start, i, i + 3);
        }
        i += 1;
    }

    (content_start, len, len)
}

fn is_preserved_uri_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("file") || scheme.eq_ignore_ascii_case("stdin")
}

#[derive(Clone, Copy)]
enum UriSemicolonPolicy {
    Always,
    UnlessInUserinfo,
    BeforeSensitiveEq,
}

fn is_hard_uri_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b')' | b']' | b'>' | b',')
}

fn find_last_at_in_authority(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut last_at = None;
    while i < bytes.len() {
        if starts_with_redacted(bytes, i) {
            i += REDACTED.len();
            continue;
        }
        let b = bytes[i];
        if b == b'@' {
            last_at = Some(i);
        } else if matches!(b, b'/' | b'?' | b'#') || is_hard_uri_delimiter(b) {
            break;
        }
        i += 1;
    }
    last_at
}

fn starts_with_sensitive_eq_pair(input: &str, pos: usize) -> bool {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let key_start = skip_horizontal_ws(bytes, pos);
    if key_start >= len || !is_ident_char(bytes[key_start]) {
        return false;
    }
    let mut key_end = key_start;
    while key_end < len && is_ident_char(bytes[key_end]) {
        key_end += 1;
    }
    if !is_sensitive_eq_key(&input[key_start..key_end]) {
        return false;
    }
    let eq_pos = skip_horizontal_ws(bytes, key_end);
    eq_pos < len && bytes[eq_pos] == b'='
}

fn scan_uri_end(input: &str, start: usize, semicolon_policy: UriSemicolonPolicy) -> usize {
    let bytes = input.as_bytes();
    let mut uri_end = start;
    let mut in_authority = true;
    let mut last_at_in_authority: Option<Option<usize>> = None;
    while uri_end < bytes.len() {
        if starts_with_redacted(bytes, uri_end) {
            uri_end += REDACTED.len();
            continue;
        }
        let b = bytes[uri_end];
        if is_hard_uri_delimiter(b) {
            break;
        }
        if matches!(b, b'/' | b'?' | b'#') {
            in_authority = false;
        } else if b == b';' {
            let should_stop = match semicolon_policy {
                UriSemicolonPolicy::Always => true,
                UriSemicolonPolicy::UnlessInUserinfo => {
                    if in_authority {
                        let last_at = *last_at_in_authority
                            .get_or_insert_with(|| find_last_at_in_authority(bytes, uri_end + 1));
                        last_at.is_none_or(|at| uri_end >= at)
                    } else {
                        true
                    }
                }
                UriSemicolonPolicy::BeforeSensitiveEq => {
                    starts_with_sensitive_eq_pair(input, uri_end + 1)
                }
            };
            if should_stop {
                break;
            }
        }
        uri_end += 1;
    }
    uri_end
}

fn scan_bounded_quoted_key(
    input: &str,
    open_quote_pos: usize,
    quote: u8,
) -> Option<(usize, usize, usize)> {
    let bytes = input.as_bytes();
    let content_start = open_quote_pos + 1;
    let limit = (content_start + MAX_SENSITIVE_KEY_LEN).min(bytes.len());
    let mut i = content_start;
    while i < limit {
        let b = bytes[i];
        if b == quote {
            return Some((content_start, i, i + 1));
        }
        if !is_ident_char(b) {
            return None;
        }
        i += 1;
    }
    None
}

fn scan_bounded_json_escaped_quoted_key(
    input: &str,
    open_pos: usize,
) -> Option<(usize, usize, usize)> {
    let bytes = input.as_bytes();
    let content_start = open_pos + 2;
    let limit = (content_start + MAX_SENSITIVE_KEY_LEN).min(bytes.len());
    let mut i = content_start;
    while i < limit {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
            return Some((content_start, i, i + 2));
        }
        if !is_ident_char(b) {
            return None;
        }
        i += 1;
    }
    None
}

fn match_standalone_uri_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if start > 0 && is_uri_scheme_char(bytes[start - 1]) {
        return None;
    }
    if start >= bytes.len() || !bytes[start].is_ascii_alphabetic() {
        return None;
    }
    let mut pos = start + 1;
    while pos < bytes.len() && is_uri_scheme_char(bytes[pos]) {
        pos += 1;
    }
    if pos + 3 > bytes.len() || &bytes[pos..pos + 3] != b"://" {
        return None;
    }
    let scheme = &input[start..pos];
    let semicolon_policy = if is_preserved_uri_scheme(scheme) {
        UriSemicolonPolicy::BeforeSensitiveEq
    } else {
        UriSemicolonPolicy::Always
    };
    Some(scan_uri_end(input, pos + 3, semicolon_policy))
}

fn scan_kv_value(
    input: &str,
    val_start: usize,
    allow_unquoted: bool,
) -> Option<(usize, usize, usize)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if val_start >= len {
        return if allow_unquoted {
            Some((val_start, val_start, val_start))
        } else {
            None
        };
    }

    if val_start + 3 <= len && &bytes[val_start..val_start + 3] == b"\"\"\"" {
        return Some(scan_triple_quoted_content(input, val_start, b'"', true));
    }
    if val_start + 3 <= len && &bytes[val_start..val_start + 3] == b"'''" {
        return Some(scan_triple_quoted_content(input, val_start, b'\'', false));
    }
    if val_start + 1 < len && bytes[val_start] == b'\\' && bytes[val_start + 1] == b'"' {
        return Some(scan_json_escaped_double_quoted_content(input, val_start));
    }
    if bytes[val_start] == b'"' {
        return Some(scan_escaped_quoted_content(
            input,
            val_start,
            b'"',
            allow_unquoted,
        ));
    }
    if bytes[val_start] == b'\'' {
        // Support TOML literal single-quoted strings (including trailing `\` before newline
        // or `,`/`;`/`}`/`]`), SQL/DSN doubled `''`, and single-line libpq `\'` escapes.
        // Trade-off: a libpq password containing `\'` immediately followed (after optional
        // spaces) by `,`/`;`/`}`/`]` is treated as a closed TOML literal string.
        let content_start = val_start + 1;
        let mut i = content_start;
        while i < len && !matches!(bytes[i], b'\r' | b'\n') {
            if bytes[i] == b'\\' && i + 1 < len {
                if bytes[i + 1] == b'\'' {
                    let after_ws = skip_horizontal_ws(bytes, i + 2);
                    if after_ws >= len
                        || matches!(bytes[after_ws], b'\r' | b'\n' | b',' | b';' | b'}' | b']')
                    {
                        return Some((content_start, i + 1, i + 2));
                    }
                    i += 2;
                    continue;
                }
                if bytes[i + 1] == b'\\' {
                    i += 2;
                    continue;
                }
            }
            if bytes[i] == b'\'' {
                if i + 1 < len && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                return Some((content_start, i, i + 1));
            }
            i += 1;
        }
        return Some((content_start, i, i));
    }

    if !allow_unquoted {
        return None;
    }

    let mut end = val_start;
    while end < len {
        if starts_with_redacted(bytes, end) {
            end += REDACTED.len();
            continue;
        }
        if is_unquoted_kv_delimiter(bytes[end]) {
            break;
        }
        end += 1;
    }
    Some((val_start, end, end))
}

fn redact_kv_and_json_secrets(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = None;
    let mut copied_until = 0;
    let mut i = 0;

    while i < len {
        // Skip standalone scheme://... URIs so Pass 4 handles them via ads_types::sanitize_uri
        // (preserving file:// and stdin:// and query-parameter boundaries).
        if let Some(uri_end) = match_standalone_uri_end(input, i) {
            i = uri_end;
            continue;
        }

        // Quoted key: JSON `"key": "val"`, JSON-escaped `\"key\": \"val\"`, or TOML `"key" = ...` / `'key' = ...`.
        let bounded_quoted_key = if bytes[i] == b'"' || bytes[i] == b'\'' {
            scan_bounded_quoted_key(input, i, bytes[i])
        } else if bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] == b'"' {
            scan_bounded_json_escaped_quoted_key(input, i)
        } else {
            None
        };
        if let Some((key_start, key_end, after_key_quote)) = bounded_quoted_key {
            let key = &input[key_start..key_end];
            if is_sensitive_key(key) {
                let mut sep_pos = after_key_quote;
                while sep_pos < len && bytes[sep_pos].is_ascii_whitespace() {
                    sep_pos += 1;
                }
                if sep_pos < len && (bytes[sep_pos] == b':' || bytes[sep_pos] == b'=') {
                    let sep = bytes[sep_pos];
                    let mut val_start = sep_pos + 1;
                    while val_start < len && bytes[val_start].is_ascii_whitespace() {
                        val_start += 1;
                    }
                    if let Some((content_start, content_end, next_pos)) =
                        scan_kv_value(input, val_start, sep == b'=')
                    {
                        if &input[content_start..content_end] != REDACTED {
                            push_replacement(
                                &mut out,
                                &mut copied_until,
                                input,
                                content_start,
                                content_end,
                                REDACTED,
                            );
                        }
                        i = next_pos;
                        continue;
                    }
                }
            }
            // Advance by 1 byte so secrets embedded inside non-sensitive quoted strings
            // (e.g. `{"error": "password=s3cr3t"}`) are still scanned.
            i += 1;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i += 1;
            continue;
        }

        // Unquoted key=value (TOML / DSN / log snippets).
        if (i == 0 || !is_ident_char(bytes[i - 1])) && is_ident_char(bytes[i]) {
            let key_start = i;
            let mut key_end = i;
            while key_end < len && is_ident_char(bytes[key_end]) {
                key_end += 1;
            }
            let key = &input[key_start..key_end];
            if is_sensitive_eq_key(key) {
                let eq_pos = skip_horizontal_ws(bytes, key_end);
                if eq_pos < len && bytes[eq_pos] == b'=' {
                    let val_start = skip_horizontal_ws(bytes, eq_pos + 1);
                    if let Some((content_start, content_end, next_pos)) =
                        scan_kv_value(input, val_start, true)
                    {
                        if &input[content_start..content_end] != REDACTED {
                            push_replacement(
                                &mut out,
                                &mut copied_until,
                                input,
                                content_start,
                                content_end,
                                REDACTED,
                            );
                        }
                        i = next_pos;
                        continue;
                    }
                }
            }
            i = key_end;
            continue;
        }

        i += 1;
    }

    finish_cow(input, out, copied_until)
}

fn leading_uri_end(text: &str) -> Option<usize> {
    let sep_pos = text.find("://")?;
    let scheme = &text[..sep_pos];
    let mut scheme_bytes = scheme.bytes();
    let first = scheme_bytes.next()?;
    if !first.is_ascii_alphabetic() || !scheme_bytes.all(is_uri_scheme_char) {
        return None;
    }
    Some(scan_uri_end(
        text,
        sep_pos + 3,
        UriSemicolonPolicy::UnlessInUserinfo,
    ))
}

fn append_sanitized_embedded_uris(text: &str, out: &mut String) {
    if !text.contains("://") {
        out.push_str(text);
        return;
    }

    let bytes = text.as_bytes();
    let mut cursor = 0usize;
    while let Some(rel_pos) = text[cursor..].find("://") {
        let sep_pos = cursor + rel_pos;
        let mut scheme_start = sep_pos;
        while scheme_start > cursor && is_uri_scheme_char(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        while scheme_start < sep_pos && !bytes[scheme_start].is_ascii_alphabetic() {
            scheme_start += 1;
        }
        let uri_end = scan_uri_end(text, sep_pos + 3, UriSemicolonPolicy::UnlessInUserinfo);
        out.push_str(&text[cursor..scheme_start]);
        if scheme_start < sep_pos {
            let candidate = &text[scheme_start..uri_end];
            out.push_str(sanitize_uri(candidate).as_ref());
        } else {
            out.push_str(&text[scheme_start..uri_end]);
        }
        cursor = uri_end;
    }
    out.push_str(&text[cursor..]);
}

fn sanitize_uris(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(uri_end) = leading_uri_end(rest) {
        out.push_str(sanitize_uri(&rest[..uri_end]).as_ref());
        rest = &rest[uri_end..];
    }
    if !rest.is_empty() {
        append_sanitized_embedded_uris(rest, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sanitize_error_or_detail_text;

    #[test]
    fn redacts_pem_private_key_blocks_complete_and_truncated() {
        let multiline = "load error:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA123456\nabcdef==\n-----END RSA PRIVATE KEY-----\ntrailing";
        assert_eq!(
            sanitize_error_or_detail_text(multiline),
            "load error:\n[REDACTED_PEM]\ntrailing"
        );

        let lowercase_ec =
            "bad key: -----begin ec private key-----\nMHcCAQEEI...\n-----end ec private key-----";
        assert_eq!(
            sanitize_error_or_detail_text(lowercase_ec),
            "bad key: [REDACTED_PEM]"
        );

        let truncated = "truncated: -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA";
        assert_eq!(
            sanitize_error_or_detail_text(truncated),
            "truncated: [REDACTED_PEM]"
        );

        let public_cert =
            "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOC\n-----END CERTIFICATE-----";
        assert_eq!(sanitize_error_or_detail_text(public_cert), public_cert);
    }

    #[test]
    fn redacts_http_headers_and_standalone_bearer_tokens() {
        assert_eq!(
            sanitize_error_or_detail_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def"),
            "Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("authorization: basic dXNlcjpwYXNz"),
            "authorization: basic [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Authorization: Token ghp_secret123"),
            "Authorization: Token [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Authorization: raw_secret_value"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("X-Api-Key: sk_live_12345, status=401"),
            "X-Api-Key: [REDACTED], status=401"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Cookie: sid=abc; theme=dark\nHost: example.com"),
            "Cookie: [REDACTED]\nHost: example.com"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Set-Cookie: sid=abc; HttpOnly; Secure"),
            "Set-Cookie: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("failed with Bearer tok_98765 in header"),
            "failed with Bearer [REDACTED] in header"
        );
        assert_eq!(
            sanitize_error_or_detail_text("cupbearer note and non-bearer text"),
            "cupbearer note and non-bearer text"
        );
    }

    #[test]
    fn redacts_json_and_toml_secret_pairs_with_escapes_and_multiline() {
        let json = r#"{"password": "p\"ss\\word", "user": "alice", "aws_secret_access_key": "wJalrXUtnFEMI"}"#;
        assert_eq!(
            sanitize_error_or_detail_text(json),
            r#"{"password": "[REDACTED]", "user": "alice", "aws_secret_access_key": "[REDACTED]"}"#
        );

        let toml_snippet =
            "TOML parse error at line 3:\npassword = \"s3cr3t\"\npassphrase = 'my pass'\n";
        assert_eq!(
            sanitize_error_or_detail_text(toml_snippet),
            "TOML parse error at line 3:\npassword = \"[REDACTED]\"\npassphrase = '[REDACTED]'\n"
        );

        let toml_basic_multiline = "private_key = \"\"\"line1\nline2\"\"\"";
        assert_eq!(
            sanitize_error_or_detail_text(toml_basic_multiline),
            "private_key = \"\"\"[REDACTED]\"\"\""
        );

        let toml_literal_multiline = "db_password = '''line1\nline2'''";
        assert_eq!(
            sanitize_error_or_detail_text(toml_literal_multiline),
            "db_password = '''[REDACTED]'''"
        );

        let unquoted = "connect failed: client_secret=shh_123, user=bob; session_token=tok_456}";
        assert_eq!(
            sanitize_error_or_detail_text(unquoted),
            "connect failed: client_secret=[REDACTED], user=bob; session_token=[REDACTED]}"
        );
    }

    #[test]
    fn redacts_uri_values_under_sensitive_keys_while_preserving_standalone_file_and_stdin_uris() {
        assert_eq!(
            sanitize_error_or_detail_text("token=https://hooks.slack.com/services/T000/B000/XXXX"),
            "token=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("password=file:///tmp/my_secret"),
            "password=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                "failed to read file:///tmp/my_secret?password=1#token=2"
            ),
            "failed to read file:///tmp/my_secret?password=1#token=2"
        );
        assert_eq!(
            sanitize_error_or_detail_text("stream error on stdin://-"),
            "stream error on stdin://-"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                "connect failed for postgres://alice:s3cr3t@db.corp:5432/prod?token=abc&sslmode=require"
            ),
            "connect failed for postgres://db.corp:5432/prod?token=[REDACTED]&sslmode=require"
        );
        assert_eq!(
            sanitize_error_or_detail_text("host=db user=app password='p@ s' sslmode=require"),
            "host=db user=app password='[REDACTED]' sslmode=require"
        );
    }

    #[test]
    fn handles_utf8_cyrillic_emoji_and_multibyte_pem_header_without_panicking() {
        assert_eq!(
            sanitize_error_or_detail_text("ошибка: пароль — проверка… 🔐 password=секрет"),
            "ошибка: пароль — проверка… 🔐 password=[REDACTED]"
        );

        let long_utf8_pem = format!("-----BEGIN x{}", "é".repeat(64));
        assert_eq!(sanitize_error_or_detail_text(&long_utf8_pem), long_utf8_pem);
    }

    #[test]
    fn redacts_semicolon_separated_secrets_after_embedded_uris_and_literal_redacted() {
        assert_eq!(
            sanitize_error_or_detail_text("token=tok1 url=postgres://u:p@h/db;password=s3cr3t"),
            "token=[REDACTED] url=postgres://h/db;password=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                "Authorization: Bearer tok1; url=postgres://u:p@h/db;password=s3cr3t"
            ),
            "Authorization: Bearer [REDACTED]; url=postgres://h/db;password=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("[REDACTED] host=db;password=s3cr3t"),
            "[REDACTED] host=db;password=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("postgres://u:p;1@h/db"),
            "postgres://h/db"
        );
        assert_eq!(
            sanitize_error_or_detail_text("connect failed for postgres://u:p;1@h/db"),
            "connect failed for postgres://h/db"
        );
        assert_eq!(
            sanitize_error_or_detail_text("postgres://u:p;foo@h/db?token=abc"),
            "postgres://h/db?token=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("[postgres://u:p@h/db?token=abc]"),
            "[postgres://h/db?token=[REDACTED]]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("postgres://u:p;password=s3cr3t@h/db"),
            "postgres://h/db"
        );
        assert_eq!(
            sanitize_error_or_detail_text("postgres://alice:s3cr3t;token=tok1@db.corp:5432/prod"),
            "postgres://db.corp:5432/prod"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                "token=https://u:p@hooks.slack.com/services/T000/B000/XXXX?api_key=1"
            ),
            "token=[REDACTED]"
        );
    }

    #[test]
    fn redacts_unknown_authorization_schemes_toml_single_quote_backslash_and_many_quotes() {
        assert_eq!(
            sanitize_error_or_detail_text("Authorization: CustomScheme s3cr3t"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Authorization: CustomScheme s3cr3t, status=401"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"Authorization: CustomScheme "s3cr3t""#),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Authorization: Api-Token 's3cr3t'"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                r#"Authorization: CustomScheme realm="a", response="s3cr3t""#
            ),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                r#"Authorization: CustomScheme sep=":", response="s3cr3t""#
            ),
            "Authorization: [REDACTED]"
        );
        for case in [
            r#"{"error": "Authorization: CustomScheme s3cr3t"}"#,
            r#"{"error": "Authorization: CustomScheme tok1 ", "token": "s3cr3t"}"#,
            r#"{"error": "Authorization: CustomScheme ", "token": "s3cr3t"}"#,
            r#"{"error": "Authorization: CustomScheme key=", "token": "s3cr3t"}"#,
        ] {
            let out = sanitize_error_or_detail_text(case);
            assert!(!out.contains("s3cr3t"), "leaked secret in {out}");
            assert!(!out.contains("tok1"), "leaked token in {out}");
            assert!(
                out.contains("Authorization: [REDACTED]"),
                "unexpected {out}"
            );
        }

        let toml_backslash_sq = "password = 'abc\\'\ntoken = 's3cr3t'";
        assert_eq!(
            sanitize_error_or_detail_text(toml_backslash_sq),
            "password = '[REDACTED]'\ntoken = '[REDACTED]'"
        );
        assert_eq!(
            sanitize_error_or_detail_text("{ password = 'abc\\', token = 's3cr3t' }"),
            "{ password = '[REDACTED]', token = '[REDACTED]' }"
        );
        assert_eq!(
            sanitize_error_or_detail_text("{ password = 'abc\\' , token = 's3cr3t' }"),
            "{ password = '[REDACTED]' , token = '[REDACTED]' }"
        );
        assert_eq!(
            sanitize_error_or_detail_text("password = 'abc\\'  \ntoken = 's3cr3t'"),
            "password = '[REDACTED]'  \ntoken = '[REDACTED]'"
        );
        assert_eq!(
            sanitize_error_or_detail_text("host=db password='abc\\'def"),
            "host=db password='[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("host=db user=app password='abc\\'def' sslmode=require"),
            "host=db user=app password='[REDACTED]' sslmode=require"
        );

        let pathological = "\"\\\"".repeat(10_000);
        assert_eq!(sanitize_error_or_detail_text(&pathological), pathological);
    }

    #[test]
    fn redacts_json_escaped_quotes_and_dsn_variants() {
        assert_eq!(
            sanitize_error_or_detail_text(
                r#"{"error": "TOML parse error: password = \"s3cr3t\""}"#
            ),
            r#"{"error": "TOML parse error: password = \"[REDACTED]\""}"#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"{"error": "password=\"s3cr3t\""}"#),
            r#"{"error": "password=\"[REDACTED]\""}"#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"{"error": "\"password\": \"s3cr3t\""}"#),
            r#"{"error": "\"password\": \"[REDACTED]\""}"#
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                r#"{"error": "password = \"abc\\\\\", \"token\": \"s3cr3t\""}"#
            ),
            r#"{"error": "password = \"[REDACTED]\", \"token\": \"[REDACTED]\""}"#
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                r#"{"error": "\"password\": \"abc\\\\\", \"token\": \"s3cr3t\""}"#
            ),
            r#"{"error": "\"password\": \"[REDACTED]\", \"token\": \"[REDACTED]\""}"#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"{"error": "password = \"a\\\"b\""}"#),
            r#"{"error": "password = \"[REDACTED]\""}"#
        );

        // DSN formats covered by Pass 3 + Pass 4 (libpq, Azure, SQL doubled quotes).
        assert_eq!(
            sanitize_error_or_detail_text(
                "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=secret==;"
            ),
            "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=[REDACTED];"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=AbCd+123/=="
            ),
            "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Server=db;Password='p''secret';User=app;"),
            "Server=db;Password='[REDACTED]';User=app;"
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"AccountKey="k""secret";"#),
            r#"AccountKey="[REDACTED]";"#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"host=db user=app password="p; s\"x" dbname=prod"#),
            r#"host=db user=app password="[REDACTED]" dbname=prod"#
        );
        assert_eq!(
            sanitize_error_or_detail_text("host=db key=k1; auth=a1; sig=s1"),
            "host=db key=[REDACTED]; auth=[REDACTED]; sig=[REDACTED]"
        );
    }

    #[test]
    fn redacts_quoted_bearer_and_api_key_tokens() {
        assert_eq!(
            sanitize_error_or_detail_text(r#"Authorization: Bearer "tok_123""#),
            r#"Authorization: Bearer "[REDACTED]""#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"Authorization: Bearer ":tok_123""#),
            r#"Authorization: Bearer "[REDACTED]""#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"Authorization: Bearer """#),
            r#"Authorization: Bearer """#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"X-Api-Key: "sk_live_123""#),
            r#"X-Api-Key: "[REDACTED]""#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"X-Api-Key: ",sk_123""#),
            r#"X-Api-Key: "[REDACTED]""#
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"Bearer "tok_123""#),
            r#"Bearer "[REDACTED]""#
        );
        let unclosed_bearer = sanitize_error_or_detail_text(r#"Bearer ",s3cr3t"#);
        assert!(!unclosed_bearer.contains("s3cr3t"));
        assert!(unclosed_bearer.contains("[REDACTED]"));

        assert_eq!(
            sanitize_error_or_detail_text(r#"Authorization: "Basic dXNlcjpwYXNz""#),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"Authorization: "raw_secret_value""#),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Authorization: 'raw_secret_value'"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"Authorization: "CustomScheme s3cr3t""#),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("password = \"unclosed\ntoken = \"s3cr3t\""),
            "password = \"[REDACTED]\ntoken = \"[REDACTED]\""
        );
    }

    #[test]
    fn sanitize_is_idempotent_across_all_categories_and_redacts_redacted_prefix_suffix() {
        assert_eq!(
            sanitize_error_or_detail_text("Authorization: Bearer [REDACTED]my_secret_suffix"),
            "Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("X-Api-Key: [REDACTED]my_secret_suffix, status=401"),
            "X-Api-Key: [REDACTED], status=401"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Bearer [REDACTED]my_secret_suffix"),
            "Bearer [REDACTED]"
        );

        let samples = [
            "load error:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA123456\n-----END RSA PRIVATE KEY-----\ntrailing",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def",
            "Authorization: Digest username=\"Mufasa\", response=\"secret\"",
            "Authorization: CustomScheme s3cr3t",
            "Proxy-Authorization: Basic dXNlcjpwYXNz",
            "Proxy-Authorization: Digest username=\"Mufasa\", response=\"secret\"",
            "Proxy-Authorization: CustomScheme s3cr3t",
            "X-Api-Key: sk_live_12345, status=401",
            "Cookie: sid=abc; theme=dark\nHost: example.com",
            "Set-Cookie: sid=abc; HttpOnly; Secure",
            "failed with Bearer tok_98765 in header",
            "connect failed for postgres://alice:s3cr3t@db.corp:5432/prod?token=abc&sslmode=require",
            r#"{"password": "s3cr3t", "proxy-authorization": "Basic dXNlcjpwYXNz"}"#,
            "password = \"s3cr3t\"\npassphrase = 'my pass'\n",
            "Server=db;Password='p''secret';AccountKey=secret==;User=app;",
        ];
        for sample in samples {
            let once = sanitize_error_or_detail_text(sample);
            let twice = sanitize_error_or_detail_text(&once);
            assert_eq!(twice, once, "sanitizer must be idempotent for: {sample}");
        }
    }

    #[test]
    fn redacts_proxy_authorization_headers_and_json_key() {
        assert_eq!(
            sanitize_error_or_detail_text("Proxy-Authorization: Basic dXNlcjpwYXNz"),
            "Proxy-Authorization: Basic [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                r#"proxy-authorization: Digest username="Mufasa", response="secret""#
            ),
            "proxy-authorization: Digest [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("Proxy-Authorization: CustomScheme s3cr3t"),
            "Proxy-Authorization: [REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text(r#"{"proxy-authorization": "Basic dXNlcjpwYXNz"}"#),
            r#"{"proxy-authorization": "[REDACTED]"}"#
        );
    }

    #[test]
    fn sanitizes_prefixed_uri_schemes_and_semicolon_separated_uris() {
        assert_eq!(
            sanitize_error_or_detail_text("401-https://user:pass@host/api?token=abc"),
            "401-https://host/api?token=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("1.postgres://alice:s3cr3t@db.corp/prod"),
            "1.postgres://db.corp/prod"
        );
        assert_eq!(
            sanitize_error_or_detail_text("...https://alice:s3cr3t@host/api"),
            "...https://host/api"
        );
        assert_eq!(
            sanitize_error_or_detail_text("coap+tcp://alice:s3cr3t@host/api?token=abc"),
            "coap+tcp://host/api?token=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("123://not-a-valid-scheme/path"),
            "123://not-a-valid-scheme/path"
        );
        assert_eq!(
            sanitize_error_or_detail_text(
                "Endpoint=sb://ns.servicebus.windows.net/;Mirror=postgres://alice:s3cr3t@db.corp:5432/prod"
            ),
            "Endpoint=sb://ns.servicebus.windows.net/;Mirror=postgres://db.corp:5432/prod"
        );
        assert_eq!(
            sanitize_error_or_detail_text("https://h1/a;https://u2:p2@h2/b"),
            "https://h1/a;https://h2/b"
        );
        assert_eq!(
            sanitize_error_or_detail_text("https://h1;https://u2:p2@h2/b"),
            "https://h1;https://h2/b"
        );
        assert_eq!(
            sanitize_error_or_detail_text("postgres://u:p;1@h/db"),
            "postgres://h/db"
        );
        let many_semicolons = format!("https://{}@h/db", ";".repeat(50_000));
        assert_eq!(
            sanitize_error_or_detail_text(&many_semicolons),
            "https://h/db"
        );
    }

    #[test]
    fn redacts_sensitive_key_pairs_after_semicolon_following_file_or_stdin_uris() {
        assert_eq!(
            sanitize_error_or_detail_text("failed to open file:///tmp/report.csv;password=s3cr3t"),
            "failed to open file:///tmp/report.csv;password=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("source=stdin://-;token=s3cr3t"),
            "source=stdin://-;token=[REDACTED]"
        );
        assert_eq!(
            sanitize_error_or_detail_text("file:///tmp/a;b?password=1#token=2"),
            "file:///tmp/a;b?password=1#token=2"
        );
    }
}
