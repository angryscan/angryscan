//! TUF repository transports (`FileTufTransport` + feature-gated `HttpTufTransport`),
//! transport URL factory, and ordered mirror fallback helpers.

use std::path::PathBuf;

use ads_config::plugins::parse_registry_file_url_for as config_parse_registry_file_url_for;
use ads_config::{ConfigError, PluginRegistryConfig};
use ads_plugin::tuf::{FileTufTransport, TufError, TufTransport};
use ads_types::sanitize_uri;

use crate::error::AppError;

#[cfg(feature = "online-registry")]
use std::io::{Read, Write};
#[cfg(feature = "online-registry")]
use std::sync::Arc;
#[cfg(feature = "online-registry")]
use std::time::Duration;

#[cfg(feature = "online-registry")]
use ads_config::plugins::validate_http_authority;
#[cfg(feature = "online-registry")]
use ads_types::dsn_has_embedded_credentials;

/// Default TCP/TLS connection timeout for [`HttpTufTransport`].
#[cfg(feature = "online-registry")]
pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default response/body read timeout for [`HttpTufTransport`].
#[cfg(feature = "online-registry")]
pub const DEFAULT_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum HTTP redirect hops permitted per TUF request.
#[cfg(feature = "online-registry")]
pub const DEFAULT_HTTP_MAX_REDIRECTS: usize = 5;

#[cfg(feature = "online-registry")]
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Parses a `file://` TUF registry mirror URL into a strict local filesystem [`PathBuf`].
///
/// Requires an absolute path (`file:///abs/path` or Windows `file:///C:/...`) and rejects
/// relative paths, `?` query / `#` fragment components, `..` traversal segments, NUL/control
/// characters, and percent-encoded traversal or separator sequences.
pub fn parse_registry_file_url(url: &str) -> Result<PathBuf, AppError> {
    parse_registry_file_url_for(url, cfg!(windows)).map(PathBuf::from)
}

pub(crate) fn parse_registry_file_url_for(
    url: &str,
    windows_style: bool,
) -> Result<String, AppError> {
    config_parse_registry_file_url_for(url, windows_style).map_err(|reason| {
        AppError::InvalidFileUri {
            uri: sanitize_uri(url).into_owned(),
            reason,
        }
    })
}

/// Synchronous HTTPS/HTTP TUF transport backed by `ureq` + `rustls` (`ring`) + OS native root
/// certificates (`rustls-native-certs`), with zero `tokio` and zero `openssl-sys`.
#[cfg(feature = "online-registry")]
#[derive(Debug, Clone)]
pub struct HttpTufTransport {
    base_url: String,
    allow_insecure_http: bool,
    max_redirects: usize,
    agent: ureq::Agent,
}

#[cfg(feature = "online-registry")]
impl HttpTufTransport {
    /// Creates an [`HttpTufTransport`] for `base_url`.
    ///
    /// Rejects `http://` immediately when `allow_insecure_http == false`, and rejects embedded
    /// credentials (`user:pass@`), invalid ports, or unsupported schemes before any network I/O.
    pub fn new(base_url: &str, allow_insecure_http: bool) -> Result<Self, AppError> {
        let normalized = validate_http_base_url(base_url, allow_insecure_http)?;
        let agent = build_ureq_agent(DEFAULT_HTTP_CONNECT_TIMEOUT, DEFAULT_HTTP_READ_TIMEOUT)?;
        Ok(Self {
            base_url: normalized,
            allow_insecure_http,
            max_redirects: DEFAULT_HTTP_MAX_REDIRECTS,
            agent,
        })
    }

    /// Returns the normalized base URL (without trailing `/`).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns whether plain `http://` requests are permitted for this transport.
    #[must_use]
    pub const fn allow_insecure_http(&self) -> bool {
        self.allow_insecure_http
    }

    fn get_with_redirects(
        &self,
        relative_path: &str,
    ) -> Result<ureq::http::Response<ureq::Body>, TufError> {
        validate_tuf_relative_path(relative_path)?;
        let mut current_url = format!("{}/{relative_path}", self.base_url);

        for hop in 0..=self.max_redirects {
            let response = self.agent.get(&current_url).call().map_err(|err| {
                TufError::Transport(format!("HTTP request failed for '{relative_path}': {err}"))
            })?;
            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == self.max_redirects {
                    return Err(TufError::Transport(format!(
                        "too many HTTP redirects (exceeded max {}) for '{relative_path}'",
                        self.max_redirects
                    )));
                }
                let location = response
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        TufError::Transport(format!(
                            "HTTP redirect {status} missing valid Location header for '{relative_path}'"
                        ))
                    })?;
                current_url = resolve_and_validate_redirect(
                    &current_url,
                    location,
                    self.allow_insecure_http,
                )?;
                continue;
            }

            if status == 404 {
                return Err(TufError::NotFound(relative_path.to_owned()));
            }
            if !(200..300).contains(&status) {
                return Err(TufError::Transport(format!(
                    "unexpected HTTP status {status} for '{relative_path}'"
                )));
            }
            return Ok(response);
        }

        Err(TufError::Transport(format!(
            "too many HTTP redirects (exceeded max {}) for '{relative_path}'",
            self.max_redirects
        )))
    }
}

#[cfg(feature = "online-registry")]
impl TufTransport for HttpTufTransport {
    fn fetch_metadata(&self, relative_path: &str, max_bytes: usize) -> Result<Vec<u8>, TufError> {
        let response = self.get_with_redirects(relative_path)?;
        let limit_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let mut buf = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(limit_u64.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|err| {
                TufError::Transport(format!(
                    "failed reading HTTP metadata '{relative_path}': {err}"
                ))
            })?;
        if buf.len() > max_bytes {
            return Err(TufError::SizeLimitExceeded {
                path: relative_path.to_owned(),
                max_bytes: limit_u64,
            });
        }
        Ok(buf)
    }

    fn fetch_target_to_writer(
        &self,
        relative_path: &str,
        max_bytes: u64,
        writer: &mut dyn Write,
    ) -> Result<u64, TufError> {
        let response = self.get_with_redirects(relative_path)?;
        let mut reader = response
            .into_body()
            .into_reader()
            .take(max_bytes.saturating_add(1));
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut total: u64 = 0;

        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(TufError::Transport(format!(
                        "failed streaming HTTP target '{relative_path}': {err}"
                    )));
                }
            };
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            let next_total = total.saturating_add(n_u64);
            if next_total > max_bytes {
                return Err(TufError::SizeLimitExceeded {
                    path: relative_path.to_owned(),
                    max_bytes,
                });
            }
            writer.write_all(&buf[..n])?;
            total = next_total;
        }

        Ok(total)
    }
}

#[cfg(feature = "online-registry")]
fn build_ureq_agent(
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<ureq::Agent, AppError> {
    let native_certs = rustls_native_certs::load_native_certs();
    let certs: Vec<ureq::tls::Certificate<'static>> = native_certs
        .certs
        .into_iter()
        .map(|cert| ureq::tls::Certificate::from_der(cert.as_ref()).to_owned())
        .collect();
    if certs.is_empty() && !native_certs.errors.is_empty() {
        return Err(AppError::Tuf(TufError::Transport(format!(
            "failed to load OS native root certificates: {}",
            native_certs.errors[0]
        ))));
    }

    // `ring` is our audited Apache/OpenSSL-compatible pure-Rust+asm crypto provider (zero aws-lc-sys/cmake).
    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_config = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::new_with_certs(&certs))
        .unversioned_rustls_crypto_provider(crypto_provider)
        .build();

    let config = ureq::Agent::config_builder()
        .tls_config(tls_config)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(connect_timeout))
        .timeout_recv_response(Some(read_timeout))
        .timeout_recv_body(Some(read_timeout))
        .build();

    Ok(ureq::Agent::new_with_config(config))
}

#[cfg(feature = "online-registry")]
fn validate_tuf_relative_path(relative_path: &str) -> Result<(), TufError> {
    if relative_path.is_empty()
        || relative_path.starts_with('/')
        || relative_path.contains('\\')
        || relative_path.contains('\0')
        || relative_path.contains(['?', '#'])
        || relative_path.chars().any(char::is_control)
        || relative_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(TufError::Transport(format!(
            "unsafe relative TUF path: '{relative_path}'"
        )));
    }
    Ok(())
}

#[cfg(feature = "online-registry")]
fn validate_http_base_url(raw: &str, allow_insecure_http: bool) -> Result<String, AppError> {
    if raw.is_empty() || raw.trim().is_empty() || raw != raw.trim() {
        return Err(AppError::Config(ConfigError::InvalidConfig {
            reason: String::from("registry URL must be non-empty without surrounding whitespace"),
        }));
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(AppError::Config(ConfigError::InvalidConfig {
            reason: String::from("registry URL must not contain NUL or control characters"),
        }));
    }
    if raw.contains(['?', '#']) {
        return Err(AppError::Config(ConfigError::InvalidConfig {
            reason: String::from("registry base URL must not contain query '?' or fragment '#'"),
        }));
    }
    if dsn_has_embedded_credentials(raw) {
        return Err(AppError::Config(ConfigError::InvalidConfig {
            reason: String::from("registry URL must not contain embedded credentials"),
        }));
    }
    let rest = if let Some(rest) = raw.strip_prefix("https://") {
        rest
    } else if let Some(rest) = raw.strip_prefix("http://") {
        if !allow_insecure_http {
            return Err(AppError::Config(ConfigError::InvalidConfig {
                reason: String::from(
                    "insecure http:// registry URL rejected while allow_insecure_http = false",
                ),
            }));
        }
        rest
    } else {
        return Err(AppError::UnsupportedTransport(format!(
            "unsupported HTTP registry URL scheme in '{}'",
            sanitize_uri(raw)
        )));
    };
    validate_http_authority(rest)
        .map_err(|reason| AppError::Config(ConfigError::InvalidConfig { reason }))?;
    Ok(raw.trim_end_matches('/').to_owned())
}

/// Resolves an HTTP `Location` header against `current_url` and enforces TUF redirect security:
/// - Rejects any `https://` -> `http://` downgrade redirect (even when `allow_insecure_http == true`).
/// - Rejects `http://` redirects when `allow_insecure_http == false`.
/// - Rejects non-HTTP(S) schemes (e.g. `file://`, `ftp://`, `javascript:`).
/// - Rejects embedded `userinfo@` credentials in the authority and malformed host/port authorities,
///   while allowing presigned CDN/S3/GitHub Releases query parameters (e.g. `?X-Amz-Signature=...`).
#[cfg(feature = "online-registry")]
pub(crate) fn resolve_and_validate_redirect(
    current_url: &str,
    location: &str,
    allow_insecure_http: bool,
) -> Result<String, TufError> {
    let loc = location.trim();
    if loc.is_empty() || loc.contains('\0') || loc.chars().any(char::is_control) {
        return Err(TufError::Transport(String::from(
            "invalid HTTP redirect Location header",
        )));
    }

    let (current_is_https, current_after_scheme) =
        if let Some(rest) = strip_scheme_prefix_ascii_ci(current_url, "https://") {
            (true, rest)
        } else if let Some(rest) = strip_scheme_prefix_ascii_ci(current_url, "http://") {
            (false, rest)
        } else {
            return Err(TufError::Transport(String::from(
                "invalid current URL scheme",
            )));
        };
    let current_scheme = if current_is_https { "https" } else { "http" };
    let (current_authority, current_path_and_more) =
        match current_after_scheme.find(['/', '?', '#']) {
            Some(idx) => {
                let tail = &current_after_scheme[idx..];
                (
                    &current_after_scheme[..idx],
                    if tail.starts_with('/') { tail } else { "/" },
                )
            }
            None => (current_after_scheme, "/"),
        };

    let (resolved, target_is_https) =
        if let Some(rest) = strip_scheme_prefix_ascii_ci(loc, "https://") {
            (format!("https://{rest}"), true)
        } else if let Some(rest) = strip_scheme_prefix_ascii_ci(loc, "http://") {
            (format!("http://{rest}"), false)
        } else if let Some(scheme_rel) = loc.strip_prefix("//") {
            (format!("{current_scheme}://{scheme_rel}"), current_is_https)
        } else if has_explicit_url_scheme(loc) {
            return Err(TufError::Transport(format!(
                "refusing HTTP redirect to unsupported URL scheme: '{}'",
                sanitize_uri(loc)
            )));
        } else if loc.starts_with('/') {
            (
                format!("{current_scheme}://{current_authority}{loc}"),
                current_is_https,
            )
        } else if loc.starts_with(['?', '#']) {
            let base_path = current_path_and_more
                .split(['?', '#'])
                .next()
                .unwrap_or("/");
            (
                format!("{current_scheme}://{current_authority}{base_path}{loc}"),
                current_is_https,
            )
        } else {
            let base_path = current_path_and_more
                .split(['?', '#'])
                .next()
                .unwrap_or("/");
            let dir_end = base_path.rfind('/').map_or(0, |idx| idx + 1);
            let dir_prefix = &base_path[..dir_end];
            (
                format!("{current_scheme}://{current_authority}{dir_prefix}{loc}"),
                current_is_https,
            )
        };

    let rest = if target_is_https {
        &resolved["https://".len()..]
    } else {
        if current_is_https {
            return Err(TufError::Transport(String::from(
                "refusing HTTPS-to-HTTP downgrade redirect",
            )));
        }
        if !allow_insecure_http {
            return Err(TufError::Transport(String::from(
                "refusing insecure HTTP redirect while allow_insecure_http = false",
            )));
        }
        &resolved["http://".len()..]
    };

    validate_http_authority(rest)
        .map_err(|reason| TufError::Transport(format!("invalid HTTP redirect target: {reason}")))?;

    Ok(resolved)
}

#[cfg(feature = "online-registry")]
fn strip_scheme_prefix_ascii_ci<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&value[prefix.len()..])
    } else {
        None
    }
}

#[cfg(feature = "online-registry")]
fn has_explicit_url_scheme(location: &str) -> bool {
    let prefix = location.split(['/', '?', '#']).next().unwrap_or("");
    let Some((scheme, _)) = prefix.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Opens a [`TufTransport`] for a registry URL (`file:///...`, `https://...`, or `http://...`).
///
/// - `file://...` is always supported, even when `online-registry` is disabled.
/// - `https://...` and `http://...` require the `online-registry` Cargo feature; when disabled,
///   returns [`AppError::UnsupportedTransport`].
pub fn open_tuf_transport(
    url: &str,
    allow_insecure_http: bool,
) -> Result<Box<dyn TufTransport>, AppError> {
    if url.starts_with("file://") {
        let root_dir = parse_registry_file_url(url)?;
        return Ok(Box::new(FileTufTransport::new(root_dir)));
    }

    if url.starts_with("https://") || url.starts_with("http://") {
        #[cfg(feature = "online-registry")]
        {
            let transport = HttpTufTransport::new(url, allow_insecure_http)?;
            return Ok(Box::new(transport));
        }
        #[cfg(not(feature = "online-registry"))]
        {
            let _ = allow_insecure_http;
            let scheme = if url.starts_with("https://") {
                "https"
            } else {
                "http"
            };
            return Err(AppError::UnsupportedTransport(format!(
                "online-registry feature is disabled (cannot open {scheme}:// registry URL)"
            )));
        }
    }

    Err(AppError::UnsupportedTransport(format!(
        "unsupported registry URL scheme in '{}'",
        sanitize_uri(url)
    )))
}

/// Resolves the ordered list of registry URLs to attempt:
/// - When `explicit_url` is `Some`, uses only that URL.
/// - Otherwise uses `config.default_url` followed by `config.mirrors` (deduplicated in order).
pub fn resolve_registry_candidates(
    explicit_url: Option<&str>,
    config: &PluginRegistryConfig,
) -> Result<Vec<String>, AppError> {
    if let Some(url) = explicit_url {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(AppError::Config(ConfigError::InvalidConfig {
                reason: String::from("explicit registry URL must not be empty"),
            }));
        }
        return Ok(vec![url.to_owned()]);
    }

    let mut urls = Vec::new();
    if let Some(default_url) = &config.default_url {
        urls.push(default_url.clone());
    }
    for mirror in &config.mirrors {
        if !urls.iter().any(|existing| existing == mirror) {
            urls.push(mirror.clone());
        }
    }

    if urls.is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "no plugin registry URL configured (specify --url or configure default_url/mirrors in plugins/registry.toml)",
        )));
    }
    Ok(urls)
}

/// Executes `op` across `urls` in order, stopping at the first successful mirror.
///
/// Fallback semantics:
/// - Advances to the next candidate URL on transport/connectivity/not-found/unsupported-transport
///   failures (`TufError::Transport`, `TufError::NotFound`, `TufError::Io`,
///   `AppError::UnsupportedTransport`).
/// - Surfaces local filesystem errors (`AppError::Io`) and TUF cryptographic/verification errors
///   (rollback, insufficient signatures, hash/length mismatch, expired metadata, unauthorized
///   bootstrap root, local cache tampering, etc.) immediately so local or security failures are
///   never silently masked by another mirror.
/// - When all candidate URLs fail with transport errors, returns a diagnostic error listing every
///   attempted URL and its failure reason (or the single error directly if only one URL was given).
pub fn try_registry_candidates<T, F>(
    urls: &[String],
    allow_insecure_http: bool,
    mut op: F,
) -> Result<(String, T), AppError>
where
    F: FnMut(&str, &dyn TufTransport) -> Result<T, AppError>,
{
    if urls.is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "no registry candidate URLs provided",
        )));
    }

    let mut failures: Vec<(String, AppError)> = Vec::new();

    for url in urls {
        let transport = match open_tuf_transport(url, allow_insecure_http) {
            Ok(transport) => transport,
            Err(err) if is_mirror_fallback_error(&err) => {
                failures.push((url.clone(), err));
                continue;
            }
            Err(err) => return Err(err),
        };

        match op(url, transport.as_ref()) {
            Ok(value) => return Ok((url.clone(), value)),
            Err(err) if is_mirror_fallback_error(&err) => {
                failures.push((url.clone(), err));
            }
            Err(err) => return Err(err),
        }
    }

    if failures.len() == 1 {
        let (_, single_err) = failures.remove(0);
        return Err(single_err);
    }

    let summary = failures
        .iter()
        .map(|(url, err)| format!("{}: {err}", sanitize_uri(url)))
        .collect::<Vec<_>>()
        .join("; ");
    Err(AppError::Tuf(TufError::Transport(format!(
        "all {} plugin registry mirrors failed: {summary}",
        failures.len()
    ))))
}

const fn is_mirror_fallback_error(err: &AppError) -> bool {
    matches!(
        err,
        AppError::Tuf(TufError::Transport(_) | TufError::NotFound(_) | TufError::Io(_))
            | AppError::UnsupportedTransport(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_registry_file_url_supports_unix_and_windows_and_rejects_traversal() {
        assert_eq!(
            parse_registry_file_url_for("file:///opt/ads/registry", false).unwrap(),
            "/opt/ads/registry"
        );
        assert_eq!(
            parse_registry_file_url_for("file:///C:/ProgramData/ads/registry", true).unwrap(),
            r"C:\ProgramData\ads\registry"
        );
        assert_eq!(
            parse_registry_file_url_for("file:///C:/ProgramData/ads/registry", false).unwrap(),
            "C:/ProgramData/ads/registry"
        );

        for bad in [
            "file://relative/path",
            "file:///opt/ads/../secret",
            "file:///opt/ads/..#x",
            "file:///opt/ads/..?x",
            "file:///opt/ads/%2e%2e/secret",
            "file:///opt/ads/%2fsecret",
            "file:///opt/ads/%5csecret",
            "file:///opt/ads/%00secret",
            "file:///C:",
            "https://example.invalid/repo",
        ] {
            assert!(
                parse_registry_file_url_for(bad, false).is_err(),
                "must reject '{bad}'"
            );
        }
    }

    #[cfg(feature = "online-registry")]
    #[test]
    fn redirect_validator_blocks_https_downgrade_non_http_schemes_and_credentials() {
        // HTTPS -> HTTP downgrade is ALWAYS forbidden, even when allow_insecure_http = true.
        let downgrade = resolve_and_validate_redirect(
            "https://registry.example/repo/metadata/root.json",
            "http://registry.example/repo/metadata/root.json",
            true,
        );
        assert!(downgrade.is_err(), "HTTPS->HTTP downgrade must be rejected");

        // Relative redirects preserve HTTPS.
        assert_eq!(
            resolve_and_validate_redirect(
                "https://registry.example/repo/metadata/timestamp.json",
                "/v2/metadata/timestamp.json",
                false,
            )
            .unwrap(),
            "https://registry.example/v2/metadata/timestamp.json"
        );
        assert_eq!(
            resolve_and_validate_redirect(
                "https://registry.example/repo/metadata/1.root.json",
                "2.root.json",
                false,
            )
            .unwrap(),
            "https://registry.example/repo/metadata/2.root.json"
        );
        assert_eq!(
            resolve_and_validate_redirect(
                "https://registry.example/repo/metadata/timestamp.json",
                "//cdn.example/metadata/timestamp.json",
                false,
            )
            .unwrap(),
            "https://cdn.example/metadata/timestamp.json"
        );

        // Presigned CDN/S3/GitHub Releases redirect URLs with query signatures must be allowed.
        assert_eq!(
            resolve_and_validate_redirect(
                "https://github.com/org/repo/releases/download/v1/demo.adsbundle",
                "https://objects.githubusercontent.com/targets/demo.adsbundle?X-Amz-Signature=deadbeef&X-Amz-Credential=abc",
                false,
            )
            .unwrap(),
            "https://objects.githubusercontent.com/targets/demo.adsbundle?X-Amz-Signature=deadbeef&X-Amz-Credential=abc"
        );

        // Current URL with query/fragment directly after authority (no leading '/') resolves cleanly.
        assert_eq!(
            resolve_and_validate_redirect("https://mirror.example?x=1", "/metadata/ok.json", false)
                .unwrap(),
            "https://mirror.example/metadata/ok.json"
        );
        assert_eq!(
            resolve_and_validate_redirect("https://mirror.example?a=b/c", "ok.json", false)
                .unwrap(),
            "https://mirror.example/ok.json"
        );

        // Non-HTTP(S) schemes and embedded credentials are rejected, and secrets are redacted from errors.
        let ftp_err = resolve_and_validate_redirect(
            "https://registry.example/repo/metadata/root.json",
            "ftp://user:topsecret@mirror.example/root.json",
            true,
        )
        .expect_err("ftp:// redirect with creds must fail");
        assert!(!ftp_err.to_string().contains("topsecret"));

        let open_err = open_tuf_transport("ftp://user:topsecret@mirror.example/repo", false)
            .err()
            .expect("unsupported scheme must fail");
        assert!(!open_err.to_string().contains("topsecret"));

        for bad_loc in [
            "ftp://mirror.example/root.json",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@mirror.example/root.json",
            "https://mirror.example:0/root.json",
            "https://mirror.example:99999/root.json",
            "https://a:b:8080/root.json",
        ] {
            assert!(
                resolve_and_validate_redirect(
                    "https://registry.example/repo/metadata/root.json",
                    bad_loc,
                    true,
                )
                .is_err(),
                "must reject redirect location '{bad_loc}'"
            );
        }
    }

    #[cfg(feature = "online-registry")]
    #[test]
    fn redirect_validator_handles_query_fragment_and_case_insensitive_schemes() {
        // Relative query/fragment redirects preserve the full base_path (including filename).
        assert_eq!(
            resolve_and_validate_redirect(
                "https://cdn.example/targets/demo.adsbundle",
                "?X-Amz-Signature=abc",
                false,
            )
            .unwrap(),
            "https://cdn.example/targets/demo.adsbundle?X-Amz-Signature=abc"
        );
        assert_eq!(
            resolve_and_validate_redirect(
                "https://cdn.example/targets/demo.adsbundle?old=1",
                "?X-Amz-Signature=abc",
                false,
            )
            .unwrap(),
            "https://cdn.example/targets/demo.adsbundle?X-Amz-Signature=abc"
        );
        assert_eq!(
            resolve_and_validate_redirect(
                "https://cdn.example/targets/demo.adsbundle",
                "#checksum",
                false,
            )
            .unwrap(),
            "https://cdn.example/targets/demo.adsbundle#checksum"
        );

        // RFC 3986 case-insensitive scheme matching normalizes scheme to lowercase and still blocks downgrades.
        assert_eq!(
            resolve_and_validate_redirect(
                "https://registry.example/repo/targets/demo.adsbundle",
                "HTTPS://cdn.example/targets/demo.adsbundle",
                false,
            )
            .unwrap(),
            "https://cdn.example/targets/demo.adsbundle"
        );
        assert!(
            resolve_and_validate_redirect(
                "https://registry.example/repo/targets/demo.adsbundle",
                "HTTP://cdn.example/targets/demo.adsbundle",
                true,
            )
            .is_err(),
            "uppercase HTTP:// downgrade from https:// must be rejected"
        );
    }
}
