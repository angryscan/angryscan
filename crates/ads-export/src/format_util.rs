//! Formatting helpers for RFC 3986 URIs, SARIF 2.1.0 locations, and RFC 4180 CSV with formula-injection escaping.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::{self, Write};

use ads_config::Localizer;
use ads_types::{Locator, LocatorSegment, Severity};
use serde::{Deserialize, Serialize};

/// SARIF 2.1.0 `artifactLocation` DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifArtifactLocation {
    /// RFC 3986 percent-encoded URI.
    pub uri: String,
}

/// SARIF 2.1.0 `region` DTO (byte-offset only in streaming mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    /// Zero-based byte offset from the start of the artifact.
    pub byte_offset: u64,
    /// Length of the region in bytes.
    pub byte_length: u64,
}

/// SARIF 2.1.0 `physicalLocation` DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    /// Target artifact URI.
    pub artifact_location: SarifArtifactLocation,
    /// Byte region, when a `FileByteRange` segment is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

/// SARIF 2.1.0 `logicalLocation` DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLogicalLocation {
    /// Short name of the structural segment.
    pub name: String,
    /// Cumulative hierarchical path across container segments.
    pub fully_qualified_name: String,
    /// Segment kind (e.g. `"archive-entry"`, `"spreadsheet-cell"`, `"json-path"`, `"page"`).
    pub kind: String,
}

/// SARIF 2.1.0 `location` DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    /// Physical location in the artifact.
    pub physical_location: SarifPhysicalLocation,
    /// Structural container locations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logical_locations: Vec<SarifLogicalLocation>,
}

fn is_valid_uri_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn push_percent_encoded_path(out: &mut String, path: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0F)] as char);
        }
    }
}

fn encode_uri_rest_preserving_drive_colon(out: &mut String, rest: &str) {
    let bytes = rest.as_bytes();
    if bytes.len() >= 3
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
        && (bytes.len() == 3 || bytes[3] == b'/')
    {
        out.push('/');
        out.push(bytes[1] as char);
        out.push(':');
        push_percent_encoded_path(out, &rest[3..]);
    } else if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
    {
        out.push(bytes[0] as char);
        out.push(':');
        push_percent_encoded_path(out, &rest[2..]);
    } else {
        push_percent_encoded_path(out, rest);
    }
}

/// Applies RFC 3986 percent-encoding to a `file://` or general URI path while preserving
/// scheme `file://`, `/` separators, and Windows drive colons (`/C:/...`).
#[must_use]
pub fn percent_encode_sarif_uri(uri: &str) -> String {
    let mut out = String::with_capacity(uri.len());
    if let Some(rest) = uri.strip_prefix("file://") {
        out.push_str("file://");
        encode_uri_rest_preserving_drive_colon(&mut out, rest);
    } else if let Some(pos) = uri.find("://") {
        let scheme = &uri[..pos];
        if is_valid_uri_scheme(scheme) {
            out.push_str(scheme);
            out.push_str("://");
            encode_uri_rest_preserving_drive_colon(&mut out, &uri[pos + 3..]);
        } else {
            push_percent_encoded_path(&mut out, uri);
        }
    } else {
        push_percent_encoded_path(&mut out, uri);
    }
    out
}

/// Escapes leading CSV formula-injection triggers (`=`, `+`, `-`, `@`, `\t`, `\r`) with a `'` prefix.
#[must_use]
pub fn escape_csv_formula(cell: &str) -> Cow<'_, str> {
    if cell.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        let mut out = String::with_capacity(cell.len() + 1);
        out.push('\'');
        out.push_str(cell);
        Cow::Owned(out)
    } else {
        Cow::Borrowed(cell)
    }
}

/// Writes a single RFC 4180 CSV row with formula-injection escaping on every cell.
pub fn write_csv_row<W: Write, S: AsRef<str>>(writer: &mut W, cells: &[S]) -> io::Result<()> {
    for (idx, cell) in cells.iter().enumerate() {
        if idx > 0 {
            writer.write_all(b",")?;
        }
        let safe = escape_csv_formula(cell.as_ref());
        if safe.contains([',', '"', '\r', '\n']) {
            writer.write_all(b"\"")?;
            let mut first = true;
            for part in safe.split('"') {
                if !first {
                    writer.write_all(b"\"\"")?;
                }
                first = false;
                writer.write_all(part.as_bytes())?;
            }
            writer.write_all(b"\"")?;
        } else {
            writer.write_all(safe.as_bytes())?;
        }
    }
    writer.write_all(b"\n")
}

/// Maps [`Severity`] to a SARIF 2.1.0 `level` (`"error"`, `"warning"`, or `"note"`).
#[must_use]
pub const fn severity_to_sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// Returns the localized display string for `severity`.
#[must_use]
pub fn localized_severity(localizer: &Localizer, severity: Severity) -> String {
    let key = match severity {
        Severity::Low => "severity-low",
        Severity::Medium => "severity-medium",
        Severity::High => "severity-high",
        Severity::Critical => "severity-critical",
    };
    localizer.t(key)
}

fn format_segment(segment: &LocatorSegment) -> String {
    match segment {
        LocatorSegment::FileByteRange { start, end } => format!("bytes {start}..{end}"),
        LocatorSegment::ArchiveEntry { path } => format!("entry:{path}"),
        LocatorSegment::DocumentPage { page } => format!("page:{page}"),
        LocatorSegment::SpreadsheetCell { sheet, row, col } => format!("{sheet}!R{row}C{col}"),
        LocatorSegment::DbCell {
            table,
            pk_hash,
            column,
        } => format!(
            "{table}.{column}#{:02x}{:02x}{:02x}{:02x}",
            pk_hash[0], pk_hash[1], pk_hash[2], pk_hash[3]
        ),
        LocatorSegment::JsonPath { path } => format!("json:{path}"),
    }
}

/// Formats a [`Locator`] into a human-readable string.
#[must_use]
pub fn format_locator(locator: &Locator) -> String {
    format_locator_segments(&locator.segments)
}

/// Formats a slice of [`LocatorSegment`]s into a human-readable string.
#[must_use]
pub fn format_locator_segments(segments: &[LocatorSegment]) -> String {
    let mut out = String::new();
    for (idx, segment) in segments.iter().enumerate() {
        if idx > 0 {
            out.push_str(" > ");
        }
        let _ = write!(out, "{}", format_segment(segment));
    }
    out
}

/// Converts a [`Locator`] into a SARIF 2.1.0 [`SarifLocation`] (streaming mode: byte regions only).
#[must_use]
pub fn locator_to_sarif_location(locator: &Locator) -> SarifLocation {
    let region = locator.segments.iter().rev().find_map(|seg| match seg {
        LocatorSegment::FileByteRange { start, end } => Some(SarifRegion {
            byte_offset: *start,
            byte_length: end.saturating_sub(*start),
        }),
        _ => None,
    });

    let mut logical_locations = Vec::new();
    let mut fqn = String::new();

    for seg in &locator.segments {
        let (name, kind) = match seg {
            LocatorSegment::FileByteRange { .. } => continue,
            LocatorSegment::ArchiveEntry { path } => (path.clone(), "archive-entry"),
            LocatorSegment::DocumentPage { page } => (format!("page {page}"), "page"),
            LocatorSegment::SpreadsheetCell { sheet, row, col } => {
                (format!("{sheet}!R{row}C{col}"), "spreadsheet-cell")
            }
            LocatorSegment::DbCell {
                table,
                pk_hash,
                column,
            } => (
                format!(
                    "{table}.{column}#{:02x}{:02x}{:02x}{:02x}",
                    pk_hash[0], pk_hash[1], pk_hash[2], pk_hash[3]
                ),
                "db-cell",
            ),
            LocatorSegment::JsonPath { path } => (path.clone(), "json-path"),
        };

        if !fqn.is_empty() {
            fqn.push_str(" > ");
        }
        fqn.push_str(&name);

        logical_locations.push(SarifLogicalLocation {
            name,
            fully_qualified_name: fqn.clone(),
            kind: String::from(kind),
        });
    }

    SarifLocation {
        physical_location: SarifPhysicalLocation {
            artifact_location: SarifArtifactLocation {
                uri: percent_encode_sarif_uri(&locator.source_uri),
            },
            region,
        },
        logical_locations,
    }
}
