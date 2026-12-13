//! Exact inverse parser for `file://` URIs emitted by `ads-flow` without URL-unescaping.

use std::path::PathBuf;

use crate::error::AppError;

/// Converts a canonical `file://` URI produced by `ads-flow::fs` back into a local [`PathBuf`]
/// **without** performing URL percent-decoding.
///
/// Supports:
/// - Unix paths (`file:///tmp/a%20b/file.txt` -> `/tmp/a%20b/file.txt`)
/// - Windows drive paths (`file:///C:/dir/file.txt` -> `C:\dir\file.txt` on Windows)
/// - Windows UNC paths (`file://server/share/file.txt` -> `\\server\share\file.txt` on Windows)
/// - Optional `localhost` authority (`file://localhost/...`)
///
/// Rejects non-`file://` URIs such as `stdin://-` or bare relative paths.
pub fn parse_file_uri_to_path(uri: &str) -> Result<PathBuf, AppError> {
    parse_file_uri_to_path_for(uri, cfg!(windows)).map(PathBuf::from)
}

pub(crate) fn parse_file_uri_to_path_for(
    uri: &str,
    windows_style: bool,
) -> Result<String, AppError> {
    let Some(mut rest) = uri.strip_prefix("file://") else {
        return Err(AppError::InvalidFileUri {
            uri: uri.to_owned(),
            reason: String::from("URI must start with 'file://'"),
        });
    };

    if rest == "localhost" {
        return Err(AppError::InvalidFileUri {
            uri: uri.to_owned(),
            reason: String::from("file://localhost URI has empty path"),
        });
    }
    if rest.starts_with("localhost/") {
        rest = &rest["localhost".len()..];
    }

    if rest.is_empty() {
        return Err(AppError::InvalidFileUri {
            uri: uri.to_owned(),
            reason: String::from("file:// URI has empty path"),
        });
    }
    if rest.contains('\0') {
        return Err(AppError::InvalidFileUri {
            uri: uri.to_owned(),
            reason: String::from("file:// URI must not contain NUL bytes"),
        });
    }

    let bytes = rest.as_bytes();
    if bytes[0] == b'/' {
        if is_windows_drive_path(&rest[1..]) {
            let drive_path = &rest[1..];
            return Ok(if windows_style {
                drive_path.replace('/', r"\")
            } else {
                drive_path.to_owned()
            });
        }
        return Ok(rest.to_owned());
    }

    if is_windows_drive_path(rest) {
        return Ok(if windows_style {
            rest.replace('/', r"\")
        } else {
            rest.to_owned()
        });
    }

    // UNC authority form: `file://server/share/...`
    if !rest.contains('/') {
        return Err(AppError::InvalidFileUri {
            uri: uri.to_owned(),
            reason: String::from("UNC file:// URI must include server and share path"),
        });
    }

    Ok(if windows_style {
        format!(r"\\{}", rest.replace('/', r"\"))
    } else {
        format!("//{rest}")
    })
}

fn is_windows_drive_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unix_windows_unc_and_rejects_non_file_uris() {
        assert_eq!(
            parse_file_uri_to_path_for("file:///tmp/my dir/a%20b.txt", false).unwrap(),
            "/tmp/my dir/a%20b.txt"
        );
        assert_eq!(
            parse_file_uri_to_path_for("file:///C:/Users/Alice/a%20b.txt", true).unwrap(),
            r"C:\Users\Alice\a%20b.txt"
        );
        assert_eq!(
            parse_file_uri_to_path_for("file://fileserver/share/dir/a%20b.txt", true).unwrap(),
            r"\\fileserver\share\dir\a%20b.txt"
        );
        assert_eq!(
            parse_file_uri_to_path_for("file://fileserver/share/dir/a.txt", false).unwrap(),
            "//fileserver/share/dir/a.txt"
        );
        assert_eq!(
            parse_file_uri_to_path_for("file://localhost/C:/data/doc.csv", true).unwrap(),
            r"C:\data\doc.csv"
        );

        assert!(parse_file_uri_to_path_for("stdin://-", false).is_err());
        assert!(parse_file_uri_to_path_for("file://serveronly", true).is_err());
        assert!(parse_file_uri_to_path_for("file:///tmp/\0bad", false).is_err());
    }
}
