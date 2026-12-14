use std::borrow::Cow;

use ads_types::{
    dsn_has_embedded_credentials, sanitize_connection_string, sanitize_uri,
    uri_has_embedded_credentials,
};
use proptest::prelude::{Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};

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

#[test]
fn passwords_with_at_and_colons_strip_userinfo_completely() {
    let cases = [
        (
            "postgres://alice:p@ss:word@db.corp:5432/prod",
            "postgres://db.corp:5432/prod",
        ),
        (
            "amqp://user:a@b:c@d@broker.local/%2fvhost",
            "amqp://broker.local/%2fvhost",
        ),
        (
            "mysql://u:1@2:3@4:5@mysql.internal:3306/app/@team?sslmode=require",
            "mysql://mysql.internal:3306/app/@team?sslmode=require",
        ),
        (
            "https://:p@ss:word@api.example/v1#frag@1",
            "https://api.example/v1#frag@1",
        ),
        ("https://user:@api.example/v1", "https://api.example/v1"),
        ("https://@api.example/v1", "https://api.example/v1"),
    ];

    for (input, expected) in cases {
        let out = sanitize_uri(input);
        assert_eq!(out.as_ref(), expected);
        assert!(matches!(out, Cow::Owned(_)));
        assert!(uri_has_embedded_credentials(input));
        assert!(!uri_has_embedded_credentials(out.as_ref()));

        let dsn_out = sanitize_connection_string(input);
        assert_eq!(dsn_out.as_ref(), expected);
        assert!(dsn_has_embedded_credentials(input));
        assert!(!dsn_has_embedded_credentials(dsn_out.as_ref()));
    }
}

#[test]
fn oauth_fragment_and_query_tokens_redacted_preserving_non_sensitive_params() {
    let oauth_uri = "https://app.corp/callback?state=csrf_123&token=tok_q&client_secret=cs_q&x-amz-signature=sig_q&sas=sv%3D2024&page=2#access_token=at_frag&id_token=idt_frag&refresh_token=rt_frag&token_type=Bearer&expires_in=3600";
    let expected = "https://app.corp/callback?state=csrf_123&token=[REDACTED]&client_secret=[REDACTED]&x-amz-signature=[REDACTED]&sas=[REDACTED]&page=2#access_token=[REDACTED]&id_token=[REDACTED]&refresh_token=[REDACTED]&token_type=Bearer&expires_in=3600";

    let sanitized = sanitize_uri(oauth_uri);
    assert_eq!(sanitized.as_ref(), expected);
    assert!(uri_has_embedded_credentials(oauth_uri));
    assert!(!uri_has_embedded_credentials(sanitized.as_ref()));

    for key in SENSITIVE_KEYS {
        let query_and_frag =
            format!("https://host.example/cb?safe=1&{key}=sec_val#keep=ok&{key}=frag_val");
        let out = sanitize_uri(&query_and_frag);
        assert_eq!(
            out.as_ref(),
            format!("https://host.example/cb?safe=1&{key}=[REDACTED]#keep=ok&{key}=[REDACTED]")
        );
        assert!(uri_has_embedded_credentials(&query_and_frag));
    }

    let non_sensitive_lookalikes = [
        "https://host.example/cb?tokenizer=1&key_id=k1&password_hint=none&auth_mode=oidc#token_type=Bearer",
        "https://host.example/cb?token&access_token#client_secret",
    ];
    for uri in non_sensitive_lookalikes {
        let out = sanitize_uri(uri);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out.as_ref(), uri);
        assert!(!uri_has_embedded_credentials(uri));
    }
}

#[test]
fn windows_unc_and_local_file_uris_with_query_hash_and_at_preserved_byte_for_byte() {
    let file_uris = [
        "file://fileserver/share/dir/report?v=1#tag@corp.xlsx",
        "FILE:////server/share/user@pass/secret?token=1.csv",
        "file:////10.20.30.40/c$/audit/access_token=1#password=2",
        "file:///tmp/report?2026#1@corp.txt",
        "file:///var/data/a%20b?password=1#token=2",
        "FiLe:///C:/Users/alice/my%20file?secret=1#access_token=2",
    ];

    for uri in file_uris {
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
fn stdin_uris_preserved_byte_for_byte() {
    let stdin_uris = [
        "stdin://-",
        "STDIN://-",
        "StDiN://-?token=secret#access_token=abc",
    ];

    for uri in stdin_uris {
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
fn azure_and_postgresql_dsns_sanitized_preserving_quotes_and_non_sensitive_fields() {
    let cases = [
        (
            "DefaultEndpointsProtocol=https;AccountName=stor01;AccountKey=kEy+123==;EndpointSuffix=core.windows.net",
            "DefaultEndpointsProtocol=https;AccountName=stor01;AccountKey=[REDACTED];EndpointSuffix=core.windows.net",
        ),
        (
            "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Manage;SharedAccessKey=s3cr3t/key+value=",
            "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Manage;SharedAccessKey=[REDACTED]",
        ),
        (
            "AccountName = stor01; accountkey = secret==; sas = sig123",
            "AccountName = stor01; accountkey = [REDACTED]; sas = [REDACTED]",
        ),
        (
            "host=pg.corp port=5432 dbname=prod user=app password='p@ss; word:1' sslmode=require",
            "host=pg.corp port=5432 dbname=prod user=app password='[REDACTED]' sslmode=require",
        ),
        (
            r#"host=pg.corp;dbname=prod;user=app;password="p; \"word\" @1";sslmode=verify-full;"#,
            r#"host=pg.corp;dbname=prod;user=app;password="[REDACTED]";sslmode=verify-full;"#,
        ),
        (
            "host=pg.corp user=app password='p''a@s;s' application_name='app;name'",
            "host=pg.corp user=app password='[REDACTED]' application_name='app;name'",
        ),
        (
            r#"host=pg.corp user=app password="p""a@s;s" connect_timeout=10"#,
            r#"host=pg.corp user=app password="[REDACTED]" connect_timeout=10"#,
        ),
    ];

    for (input, expected) in cases {
        let out = sanitize_connection_string(input);
        assert_eq!(out.as_ref(), expected);
        assert!(matches!(out, Cow::Owned(_)));
        assert!(dsn_has_embedded_credentials(input));
        assert!(!dsn_has_embedded_credentials(out.as_ref()));
    }

    let clean_dsns = [
        "DefaultEndpointsProtocol=https;AccountName=stor01;EndpointSuffix=core.windows.net",
        "host=pg.corp port=5432 dbname=prod user=app sslmode=require",
        "host=pg.corp password='[REDACTED]' user=app",
    ];
    for dsn in clean_dsns {
        let out = sanitize_connection_string(dsn);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out.as_ref(), dsn);
        assert!(!dsn_has_embedded_credentials(dsn));
    }
}

fn non_file_scheme() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("postgres"),
        Just("postgresql"),
        Just("mysql"),
        Just("amqp"),
        Just("amqps"),
        Just("redis"),
        Just("https"),
        Just("s3"),
        Just("custom+v1.2-a"),
    ]
}

fn preserved_scheme() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("file"),
        Just("FILE"),
        Just("File"),
        Just("stdin"),
        Just("STDIN"),
        Just("StDiN"),
    ]
}

fn sensitive_key_mixed_case() -> impl Strategy<Value = String> {
    (
        0..SENSITIVE_KEYS.len(),
        proptest::collection::vec(any::<bool>(), 1..=24),
    )
        .prop_map(|(idx, upper_flags)| {
            SENSITIVE_KEYS[idx]
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if upper_flags.get(i).copied().unwrap_or(false) {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect()
        })
}

fn secret_for_uri_authority(tag: &'static str) -> impl Strategy<Value = String> {
    let ch = prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('A', 'Z'),
        proptest::char::range('0', '9'),
        Just('@'),
        Just(':'),
        Just('_'),
        Just('-'),
        Just('!'),
        Just('$'),
    ];
    proptest::collection::vec(ch, 8..=24)
        .prop_map(move |chars| format!("{tag}_{}", chars.into_iter().collect::<String>()))
}

fn secret_for_uri_param(tag: &'static str) -> impl Strategy<Value = String> {
    let ch = prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('A', 'Z'),
        proptest::char::range('0', '9'),
        Just('@'),
        Just(':'),
        Just('='),
        Just('_'),
        Just('-'),
        Just('!'),
    ];
    proptest::collection::vec(ch, 8..=24)
        .prop_map(move |chars| format!("{tag}_{}", chars.into_iter().collect::<String>()))
}

fn secret_for_quoted_dsn(tag: &'static str, quote: char) -> impl Strategy<Value = String> {
    let ch = prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('A', 'Z'),
        proptest::char::range('0', '9'),
        Just('@'),
        Just(':'),
        Just(';'),
        Just(' '),
        Just('='),
        Just('п'),
        Just('€'),
        Just('😀'),
        Just(quote),
    ];
    proptest::collection::vec(ch, 8..=24).prop_map(move |chars| {
        let mut s = format!("{tag}_");
        for c in chars {
            if c == quote {
                s.push(quote);
                s.push(quote);
            } else {
                s.push(c);
            }
        }
        s
    })
}

fn secret_for_unquoted_dsn(tag: &'static str) -> impl Strategy<Value = String> {
    let ch = prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('A', 'Z'),
        proptest::char::range('0', '9'),
        Just('@'),
        Just(':'),
        Just('='),
        Just('+'),
        Just('/'),
        Just('_'),
        Just('-'),
    ];
    proptest::collection::vec(ch, 8..=24)
        .prop_map(move |chars| format!("{tag}_{}", chars.into_iter().collect::<String>()))
}

#[derive(Debug, Clone)]
struct GeneratedUriCase {
    uri: String,
    user: String,
    pass: String,
    host: String,
    path: String,
    safe_query: String,
    query_secret: String,
    frag_secret: String,
    safe_frag: String,
}

fn generated_uri_with_creds() -> impl Strategy<Value = GeneratedUriCase> {
    (
        non_file_scheme(),
        secret_for_uri_authority("usr"),
        secret_for_uri_authority("pwd"),
        sensitive_key_mixed_case(),
        secret_for_uri_param("qtok"),
        sensitive_key_mixed_case(),
        secret_for_uri_param("ftok"),
    )
        .prop_map(
            |(scheme, user, pass, q_key, query_secret, f_key, frag_secret)| {
                let host = "db-node.corp:5432".to_string();
                let path = "/v1/@org/items".to_string();
                let safe_query = "sslmode=require".to_string();
                let safe_frag = "section=meta".to_string();
                let uri = format!(
                    "{scheme}://{user}:{pass}@{host}{path}?{safe_query}&{q_key}={query_secret}#{f_key}={frag_secret}&{safe_frag}"
                );
                GeneratedUriCase {
                    uri,
                    user,
                    pass,
                    host,
                    path,
                    safe_query,
                    query_secret,
                    frag_secret,
                    safe_frag,
                }
            },
        )
}

#[derive(Debug, Clone)]
struct GeneratedDsnCase {
    dsn: String,
    secrets: Vec<String>,
    safe_parts: Vec<String>,
}

fn generated_dsn_with_creds() -> impl Strategy<Value = GeneratedDsnCase> {
    (
        secret_for_quoted_dsn("sq", '\''),
        secret_for_quoted_dsn("dq", '"'),
        secret_for_unquoted_dsn("ak"),
        secret_for_unquoted_dsn("sas"),
        prop_oneof![Just(";"), Just(" "), Just("; ")],
        prop_oneof![Just("="), Just(" = ")],
    )
        .prop_map(|(sq_raw, dq_raw, ak, sas_val, sep, eq)| {
            let safe_host = format!("host{eq}pg.internal");
            let safe_acct = format!("AccountName{eq}stor01");
            let safe_ssl = format!("sslmode{eq}require");
            let dsn = format!(
                "{safe_host}{sep}{safe_acct}{sep}password{eq}'{sq_raw}'{sep}pwd{eq}\"{dq_raw}\"{sep}AccountKey{eq}{ak}{sep}SharedAccessKey{eq}{sas_val}{sep}{safe_ssl}"
            );
            GeneratedDsnCase {
                dsn,
                secrets: vec![sq_raw, dq_raw, ak, sas_val],
                safe_parts: vec![safe_host, safe_acct, safe_ssl],
            }
        })
}

fn generated_preserved_uri() -> impl Strategy<Value = String> {
    let suffix_ch = prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('0', '9'),
        Just('/'),
        Just('\\'),
        Just('?'),
        Just('#'),
        Just('@'),
        Just('&'),
        Just('='),
        Just(' '),
        Just(';'),
        Just('\''),
        Just('"'),
        Just('п'),
        Just('€'),
        Just('😀'),
    ];
    let suffix = proptest::collection::vec(suffix_ch, 0..=48)
        .prop_map(|chars| chars.into_iter().collect::<String>());

    (
        preserved_scheme(),
        prop_oneof![
            Just("/tmp/report?2026#1@corp.txt"),
            Just("fileserver/share/dir/report?v=1#tag@corp.xlsx"),
            Just("//server/share/user@pass/secret?token=1.csv"),
            Just("-"),
            Just("user:pass@host/file?password=1#access_token=2"),
        ],
        suffix,
    )
        .prop_map(|(scheme, base, tail)| format!("{scheme}://{base}{tail}"))
}

fn adversarial_unicode_string() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        Just("://"),
        Just("file://"),
        Just("FILE:////"),
        Just("stdin://-"),
        Just("postgres://"),
        Just("@"),
        Just(":"),
        Just("?"),
        Just("#"),
        Just("&"),
        Just("="),
        Just(";"),
        Just("'"),
        Just("\""),
        Just("\\"),
        Just(" "),
        Just("\t"),
        Just("\n"),
        Just("[REDACTED]"),
        Just("password"),
        Just("token"),
        Just("access_token"),
        Just("AccountKey"),
        Just("SharedAccessKey"),
        Just("host"),
        Just("п"),
        Just("€"),
        Just("中"),
        Just("😀"),
        Just("a"),
        Just("1"),
    ];
    proptest::collection::vec(token, 0..=28).prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn proptest_zero_leak_for_uri_credentials(case in generated_uri_with_creds()) {
        let out_uri = sanitize_uri(&case.uri);
        let out_dsn = sanitize_connection_string(&case.uri);

        prop_assert_eq!(out_uri.as_ref(), out_dsn.as_ref());
        prop_assert!(uri_has_embedded_credentials(&case.uri));
        prop_assert!(dsn_has_embedded_credentials(&case.uri));

        for secret in [&case.user, &case.pass, &case.query_secret, &case.frag_secret] {
            prop_assert!(!out_uri.contains(secret.as_str()));
        }
        for preserved in [&case.host, &case.path, &case.safe_query, &case.safe_frag] {
            prop_assert!(out_uri.contains(preserved.as_str()));
        }

        let second = sanitize_uri(out_uri.as_ref());
        prop_assert!(matches!(second, Cow::Borrowed(_)));
        prop_assert_eq!(second.as_ref(), out_uri.as_ref());
    }

    #[test]
    fn proptest_zero_leak_for_dsn_credentials(case in generated_dsn_with_creds()) {
        let out = sanitize_connection_string(&case.dsn);

        prop_assert!(dsn_has_embedded_credentials(&case.dsn));
        for secret in &case.secrets {
            prop_assert!(!out.contains(secret.as_str()));
        }
        for safe in &case.safe_parts {
            prop_assert!(out.contains(safe.as_str()));
        }

        let second = sanitize_connection_string(out.as_ref());
        prop_assert!(matches!(second, Cow::Borrowed(_)));
        prop_assert_eq!(second.as_ref(), out.as_ref());
    }

    #[test]
    fn proptest_file_and_stdin_uris_preserved_byte_for_byte(uri in generated_preserved_uri()) {
        let out_uri = sanitize_uri(&uri);
        prop_assert!(matches!(out_uri, Cow::Borrowed(_)));
        prop_assert_eq!(out_uri.as_ref(), uri.as_str());
        prop_assert!(!uri_has_embedded_credentials(&uri));

        let out_dsn = sanitize_connection_string(&uri);
        prop_assert!(matches!(out_dsn, Cow::Borrowed(_)));
        prop_assert_eq!(out_dsn.as_ref(), uri.as_str());
        prop_assert!(!dsn_has_embedded_credentials(&uri));
    }

    #[test]
    fn proptest_idempotency_and_predicate_consistency_on_arbitrary_unicode(
        s in prop_oneof![any::<String>(), adversarial_unicode_string()]
    ) {
        let uri_out = sanitize_uri(&s);
        let uri_has = uri_has_embedded_credentials(&s);
        prop_assert_eq!(uri_has, uri_out.as_ref() != s.as_str());
        prop_assert_eq!(uri_has, matches!(uri_out, Cow::Owned(_)));

        let uri_second = sanitize_uri(uri_out.as_ref());
        prop_assert!(matches!(uri_second, Cow::Borrowed(_)));
        prop_assert_eq!(uri_second.as_ref(), uri_out.as_ref());

        let dsn_out = sanitize_connection_string(&s);
        let dsn_has = dsn_has_embedded_credentials(&s);
        prop_assert_eq!(dsn_has, dsn_out.as_ref() != s.as_str());
        prop_assert_eq!(dsn_has, matches!(dsn_out, Cow::Owned(_)));

        let dsn_second = sanitize_connection_string(dsn_out.as_ref());
        prop_assert!(matches!(dsn_second, Cow::Borrowed(_)));
        prop_assert_eq!(dsn_second.as_ref(), dsn_out.as_ref());
    }
}
