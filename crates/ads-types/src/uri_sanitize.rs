//! `#![no_std]` + `alloc` URI and DSN credential sanitizer.

use alloc::borrow::Cow;
use alloc::string::String;

const REDACTED: &str = "[REDACTED]";

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "x-api-key",
    "auth",
    "authorization",
    "sig",
    "signature",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "sas",
    "key",
    "private_key",
    "sharedaccesskey",
    "accountkey",
    "session_token",
];

/// Sanitizes embedded credentials from non-file/non-stdin URIs.
///
/// Preserves `file://` and `stdin://` URIs (case-insensitive scheme) byte-for-byte via
/// [`Cow::Borrowed`]. For other `scheme://` URIs, strips `userinfo@` in the authority using
/// the last `@` and replaces sensitive query/fragment parameter values with `[REDACTED]`.
/// Returns [`Cow::Borrowed`] without allocation when nothing changes.
#[must_use]
pub fn sanitize_uri(uri: &str) -> Cow<'_, str> {
    let Some((scheme, rest_start)) = split_scheme(uri) else {
        return Cow::Borrowed(uri);
    };
    sanitize_uri_with_scheme(uri, scheme, rest_start)
}

fn sanitize_uri_with_scheme<'a>(uri: &'a str, scheme: &str, rest_start: usize) -> Cow<'a, str> {
    if is_preserved_scheme(scheme) {
        return Cow::Borrowed(uri);
    }

    let rest = &uri[rest_start..];
    if !rest.bytes().any(|b| matches!(b, b'@' | b'?' | b'#')) {
        return Cow::Borrowed(uri);
    }

    let mut out = None;
    let mut copied_until = 0;

    let auth_end_rel = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end_rel];
    if let Some(at_rel) = authority.rfind('@') {
        push_replacement(
            &mut out,
            &mut copied_until,
            uri,
            rest_start,
            rest_start + at_rel + 1,
            "",
        );
    }

    let tail_start = rest_start + auth_end_rel;
    let tail = &uri[tail_start..];
    let (before_hash, frag_start) = match tail.find('#') {
        Some(hash_rel) => (&tail[..hash_rel], Some(tail_start + hash_rel + 1)),
        None => (tail, None),
    };

    if let Some(query_rel) = before_hash.find('?') {
        let query_start = tail_start + query_rel + 1;
        let query_end = tail_start + before_hash.len();
        sanitize_param_list(uri, query_start, query_end, &mut out, &mut copied_until);
    }

    if let Some(frag_start) = frag_start {
        sanitize_param_list(uri, frag_start, uri.len(), &mut out, &mut copied_until);
    }

    finish_cow(uri, out, copied_until)
}

/// Returns `true` if `uri` contains embedded credentials that [`sanitize_uri`] removes or redacts.
#[must_use]
pub fn uri_has_embedded_credentials(uri: &str) -> bool {
    sanitize_uri(uri).as_ref() != uri
}

/// Sanitizes embedded credentials from a URI or `key=value` DSN connection string.
///
/// Delegates to [`sanitize_uri`] when `input` starts with a valid `scheme://`. Otherwise parses
/// `key=value` pairs separated by `;` or ASCII whitespace (supporting `'...'` and `"..."` quoted
/// values) and replaces sensitive values with `[REDACTED]` while preserving surrounding quotes.
/// Returns [`Cow::Borrowed`] without allocation when nothing changes.
#[must_use]
pub fn sanitize_connection_string(input: &str) -> Cow<'_, str> {
    if let Some((scheme, rest_start)) = split_scheme(input) {
        return sanitize_uri_with_scheme(input, scheme, rest_start);
    }
    sanitize_dsn(input)
}

/// Returns `true` if `input` contains embedded credentials that [`sanitize_connection_string`] removes or redacts.
#[must_use]
pub fn dsn_has_embedded_credentials(input: &str) -> bool {
    sanitize_connection_string(input).as_ref() != input
}

fn split_scheme(input: &str) -> Option<(&str, usize)> {
    let scheme_end = input.find("://")?;
    let scheme = &input[..scheme_end];
    if is_valid_scheme(scheme) {
        Some((scheme, scheme_end + 3))
    } else {
        None
    }
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_preserved_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("file") || scheme.eq_ignore_ascii_case("stdin")
}

fn is_sensitive_key(key: &str) -> bool {
    SENSITIVE_KEYS
        .iter()
        .any(|candidate| key.eq_ignore_ascii_case(candidate))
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

fn sanitize_param_list(
    source: &str,
    range_start: usize,
    range_end: usize,
    out: &mut Option<String>,
    copied_until: &mut usize,
) {
    let slice = &source[range_start..range_end];
    let mut offset = 0;
    for segment in slice.split('&') {
        if let Some(eq_rel) = segment.find('=') {
            let key = &segment[..eq_rel];
            let val = &segment[eq_rel + 1..];
            if is_sensitive_key(key) && val != REDACTED {
                let val_start = range_start + offset + eq_rel + 1;
                let val_end = range_start + offset + segment.len();
                push_replacement(out, copied_until, source, val_start, val_end, REDACTED);
            }
        }
        offset += segment.len() + 1;
    }
}

fn looks_like_key_eq_at(bytes: &[u8], mut pos: usize) -> bool {
    let key_start = pos;
    while pos < bytes.len()
        && bytes[pos] != b'='
        && bytes[pos] != b';'
        && !bytes[pos].is_ascii_whitespace()
    {
        pos += 1;
    }
    if pos == key_start {
        return false;
    }
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos < bytes.len() && bytes[pos] == b'='
}

fn scan_quoted_value(bytes: &[u8], i: &mut usize) -> (usize, usize) {
    let quote = bytes[*i];
    *i += 1;
    let start = *i;
    while *i < bytes.len() {
        if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
            *i += 2;
            continue;
        }
        if bytes[*i] == quote {
            if *i + 1 < bytes.len() && bytes[*i + 1] == quote {
                *i += 2;
                continue;
            }
            break;
        }
        *i += 1;
    }
    let end = *i;
    if *i < bytes.len() && bytes[*i] == quote {
        *i += 1;
    }
    (start, end)
}

fn sanitize_dsn(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = None;
    let mut copied_until = 0;

    while i < len {
        while i < len && (bytes[i] == b';' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= len {
            break;
        }

        let key_start = i;
        while i < len && bytes[i] != b'=' && bytes[i] != b';' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_end = i;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            continue;
        }

        let key = &input[key_start..key_end];
        let sensitive = is_sensitive_key(key);
        i += 1;

        let had_ws_after_eq = i < len && bytes[i].is_ascii_whitespace();
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let val_span = if i < len && (bytes[i] == b'\'' || bytes[i] == b'"') {
            Some(scan_quoted_value(bytes, &mut i))
        } else if !sensitive && had_ws_after_eq && looks_like_key_eq_at(bytes, i) {
            None
        } else {
            let start = i;
            while i < len && bytes[i] != b';' && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            Some((start, i))
        };

        if let Some((val_start, val_end)) = val_span {
            if sensitive && &input[val_start..val_end] != REDACTED {
                push_replacement(
                    &mut out,
                    &mut copied_until,
                    input,
                    val_start,
                    val_end,
                    REDACTED,
                );
            }
        }
    }

    finish_cow(input, out, copied_until)
}

#[cfg(test)]
mod tests {
    use alloc::borrow::Cow;

    use super::*;

    #[test]
    fn preserves_file_and_stdin_uris_byte_for_byte() {
        let cases = [
            "file:///tmp/report?v=1#tag@corp.csv",
            "file:///tmp/report?2026#1@corp.txt",
            "file:///var/data/a%20b?password=1#token=2",
            "FILE:///tmp/p@ss/secret?password=123#token=abc",
            "file://localhost/tmp/file%20name@1.txt",
            "file://fileserver/share/dir/report?v=1#tag@corp.xlsx",
            "FILE:////server/share/user@pass/secret?token=1.csv",
            "stdin://-",
            "STDIN://-",
            "stdin://custom@stream?password=1#token=2",
        ];

        for uri in cases {
            let out = sanitize_uri(uri);
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "expected Borrowed for {uri}"
            );
            assert_eq!(out.as_ref(), uri);
            assert!(!uri_has_embedded_credentials(uri));

            let dsn_out = sanitize_connection_string(uri);
            assert!(
                matches!(dsn_out, Cow::Borrowed(_)),
                "expected Borrowed from sanitize_connection_string for {uri}"
            );
            assert_eq!(dsn_out.as_ref(), uri);
            assert!(!dsn_has_embedded_credentials(uri));
        }
    }

    #[test]
    fn fast_path_returns_borrowed_without_credentials() {
        let cases = [
            "",
            "not-a-uri",
            "123://user:pass@host/db",
            "bad scheme://user:pass@host/db",
            "://user:pass@host/db",
            "postgres://db.corp:5432/prod",
            "https://example.com/users/@alice?sslmode=require&page=2#heading",
            "https://example.com/?email=a@b.com&page=2",
            "https://example.com/?token=[REDACTED]",
            "https://example.com/?token",
        ];

        for uri in cases {
            let out = sanitize_uri(uri);
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "expected Borrowed for {uri}"
            );
            assert_eq!(out.as_ref(), uri);
            assert!(!uri_has_embedded_credentials(uri));
        }
    }

    #[test]
    fn strips_authority_userinfo_using_last_at_and_keeps_path_at() {
        let uri = "postgres://alice:p@ss:word@db.corp:5432/prod/@team";
        let out = sanitize_uri(uri);
        assert_eq!(out.as_ref(), "postgres://db.corp:5432/prod/@team");
        assert!(uri_has_embedded_credentials(uri));

        let token_user = "https://ghp_secret@git.example/repo.git";
        assert_eq!(
            sanitize_uri(token_user).as_ref(),
            "https://git.example/repo.git"
        );
        assert!(uri_has_embedded_credentials(token_user));

        let amqp = "amqp://user:a@b:c@d@broker.local/%2fvhost";
        assert_eq!(sanitize_uri(amqp).as_ref(), "amqp://broker.local/%2fvhost");
        assert!(uri_has_embedded_credentials(amqp));
    }

    #[test]
    fn redacts_sensitive_query_and_oauth_fragment_params() {
        let uri = "postgres://alice:p@ss:word@db.corp:5432/prod?sslmode=require&token=tok_123&Page=2#access_token=abc&state=xyz";
        let out = sanitize_uri(uri);
        assert_eq!(
            out.as_ref(),
            "postgres://db.corp:5432/prod?sslmode=require&token=[REDACTED]&Page=2#access_token=[REDACTED]&state=xyz"
        );
        assert!(uri_has_embedded_credentials(uri));

        let empty_val = "https://host/cb?token=&safe=1#password=";
        assert_eq!(
            sanitize_uri(empty_val).as_ref(),
            "https://host/cb?token=[REDACTED]&safe=1#password=[REDACTED]"
        );
    }

    #[test]
    fn redacts_all_sensitive_keys_case_insensitively() {
        let keys = [
            "password",
            "passwd",
            "pwd",
            "pass",
            "secret",
            "client_secret",
            "token",
            "access_token",
            "refresh_token",
            "id_token",
            "api_key",
            "apikey",
            "x-api-key",
            "auth",
            "authorization",
            "sig",
            "signature",
            "x-amz-signature",
            "x-amz-security-token",
            "x-amz-credential",
            "sas",
            "key",
            "private_key",
            "sharedaccesskey",
            "accountkey",
            "session_token",
        ];

        for key in keys {
            let upper = key.to_ascii_uppercase();
            let uri = alloc::format!("https://api.example/v1?{upper}=val123&safe=ok");
            assert_eq!(
                sanitize_uri(&uri).as_ref(),
                alloc::format!("https://api.example/v1?{upper}=[REDACTED]&safe=ok")
            );
            assert!(uri_has_embedded_credentials(&uri));
        }
    }

    #[test]
    fn sanitizes_libpq_and_azure_dsns_with_and_without_quotes() {
        let libpq = "host=db user=app password='p@ s' sslmode=require";
        let out = sanitize_connection_string(libpq);
        assert_eq!(
            out.as_ref(),
            "host=db user=app password='[REDACTED]' sslmode=require"
        );
        assert!(dsn_has_embedded_credentials(libpq));

        let libpq_double = r#"host=db user=app password="p; s\"x" dbname=prod"#;
        assert_eq!(
            sanitize_connection_string(libpq_double).as_ref(),
            r#"host=db user=app password="[REDACTED]" dbname=prod"#
        );

        let azure = "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=secret==;";
        assert_eq!(
            sanitize_connection_string(azure).as_ref(),
            "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=[REDACTED];"
        );
        assert!(dsn_has_embedded_credentials(azure));

        let azure_sb = "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=AbCd+123/==";
        assert_eq!(
            sanitize_connection_string(azure_sb).as_ref(),
            "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=[REDACTED]"
        );
        assert!(dsn_has_embedded_credentials(azure_sb));

        let edge_dsns = [
            (
                "host=db password=;user=u",
                "host=db password=[REDACTED];user=u",
            ),
            (
                "host=db password='' user=u",
                "host=db password='[REDACTED]' user=u",
            ),
            ("host=db password=''", "host=db password='[REDACTED]'"),
            ("host=db password='unclosed", "host=db password='[REDACTED]"),
            (
                "host=сервер password='па роль' user=юзер",
                "host=сервер password='[REDACTED]' user=юзер",
            ),
            (
                r"host=db password='a\😀b' user=u",
                "host=db password='[REDACTED]' user=u",
            ),
        ];
        for (input, expected) in edge_dsns {
            assert_eq!(sanitize_connection_string(input).as_ref(), expected);
        }
    }

    #[test]
    fn sanitizes_dsn_with_whitespace_around_equals() {
        let cases = [
            (
                "host = db password = secret",
                "host = db password = [REDACTED]",
            ),
            (
                "host = db password = 'p@ s' sslmode = require",
                "host = db password = '[REDACTED]' sslmode = require",
            ),
            (
                "DefaultEndpointsProtocol=https; AccountKey = secret==;",
                "DefaultEndpointsProtocol=https; AccountKey = [REDACTED];",
            ),
            ("host=db password= secret", "host=db password= [REDACTED]"),
            ("host=db password= 'p@ s'", "host=db password= '[REDACTED]'"),
            (
                "host=db user= password=secret",
                "host=db user= password=[REDACTED]",
            ),
            (
                "host = db user =  password = secret",
                "host = db user =  password = [REDACTED]",
            ),
        ];

        for (input, expected) in cases {
            assert_eq!(sanitize_connection_string(input).as_ref(), expected);
            assert!(dsn_has_embedded_credentials(input));
        }
    }

    #[test]
    fn sanitizes_dsn_with_doubled_quotes_inside_quoted_values() {
        let cases = [
            (
                "Server=db;Password='p''secret';User=app;",
                "Server=db;Password='[REDACTED]';User=app;",
            ),
            (r#"AccountKey="k""secret";"#, r#"AccountKey="[REDACTED]";"#),
            (
                "host=db password='''' user=app",
                "host=db password='[REDACTED]' user=app",
            ),
            (
                r#"host=db password="""" user=app"#,
                r#"host=db password="[REDACTED]" user=app"#,
            ),
        ];

        for (input, expected) in cases {
            assert_eq!(sanitize_connection_string(input).as_ref(), expected);
            assert!(dsn_has_embedded_credentials(input));
        }
    }

    #[test]
    fn connection_string_delegates_uri_and_returns_borrowed_when_clean() {
        let uri = "https://u:p@host/path?api_key=k1";
        assert_eq!(
            sanitize_connection_string(uri).as_ref(),
            "https://host/path?api_key=[REDACTED]"
        );
        assert!(dsn_has_embedded_credentials(uri));

        let clean_dsns = [
            "",
            "host=db port=5432 user=app sslmode=require",
            "Data Source=myServer;User ID=myUser;",
            "host=db password='[REDACTED]'",
            "AccountKey=[REDACTED];",
        ];

        for dsn in clean_dsns {
            let out = sanitize_connection_string(dsn);
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "expected Borrowed for {dsn}"
            );
            assert_eq!(out.as_ref(), dsn);
            assert!(!dsn_has_embedded_credentials(dsn));
        }
    }
}
