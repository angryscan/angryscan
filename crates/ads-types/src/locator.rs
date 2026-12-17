//! Locator v1 path contracts and source fingerprint metadata.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Hierarchical address locating a finding within a scanned data source (`Locator v1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Locator {
    /// Canonical URI of the root scanned object.
    pub source_uri: String,
    /// Ordered path segments descending from the source object to the matched value.
    pub segments: Vec<LocatorSegment>,
}

impl Locator {
    /// Creates a [`Locator`] from a source URI and segment chain.
    #[must_use]
    pub fn new(source_uri: impl Into<String>, segments: Vec<LocatorSegment>) -> Self {
        Self {
            source_uri: source_uri.into(),
            segments,
        }
    }

    /// Creates a flat byte-range [`Locator`] for a regular file or stream object.
    #[must_use]
    pub fn file_byte_range(source_uri: impl Into<String>, start: u64, end: u64) -> Self {
        Self {
            source_uri: source_uri.into(),
            segments: vec![LocatorSegment::FileByteRange { start, end }],
        }
    }
}

/// Single step inside a [`Locator`] segment chain.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocatorSegment {
    /// Byte interval `[start, end)` within the enclosing byte stream or file.
    FileByteRange {
        /// Inclusive byte offset of the span start.
        start: u64,
        /// Exclusive byte offset of the span end.
        end: u64,
    },
    /// Entry path inside an archive container.
    ArchiveEntry {
        /// Relative entry path inside the archive.
        path: String,
    },
    /// 1-based or format-native page index inside a paginated document.
    DocumentPage {
        /// Page index.
        page: u32,
    },
    /// Cell coordinate inside a spreadsheet worksheet.
    SpreadsheetCell {
        /// Worksheet name.
        sheet: String,
        /// Row index.
        row: u32,
        /// Column index.
        col: u32,
    },
    /// Column cell within a database table row identified by a primary-key hash.
    DbCell {
        /// Table name.
        table: String,
        /// 16-byte hash of the primary key tuple.
        pk_hash: [u8; 16],
        /// Column name.
        column: String,
    },
    /// `JSONPath` expression locating a JSON field.
    JsonPath {
        /// `JSONPath` expression.
        path: String,
    },
    /// Structured database or `NoSQL` record cell supporting optional schema, arbitrary row
    /// locators (`rowid`, partition key, document ID), and intra-cell UTF-8 byte ranges.
    DbRecord {
        /// Optional database schema or catalog name.
        schema: Option<String>,
        /// Table or collection name.
        table: String,
        /// Opaque row or document locator (e.g. `"rowid=42"`).
        row_locator: String,
        /// Column or field name.
        column: String,
        /// Optional `[start, end)` UTF-8 byte range within the field's value.
        byte_range: Option<(u64, u64)>,
    },
    /// Absolute UTF-8 byte range `[start, end)` relative to byte `0` of the canonical extracted
    /// text of the preceding structural leaf segment.
    Utf8Span {
        /// Inclusive UTF-8 byte offset of the span start.
        start: u64,
        /// Exclusive UTF-8 byte offset of the span end.
        end: u64,
    },
}

/// Snapshot fingerprint of a scanned source object for TOCTOU and incremental checks.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct SourceFingerprint {
    /// Total object size in bytes.
    pub size_bytes: u64,
    /// Modification timestamp in nanoseconds since Unix epoch, if available.
    pub mtime_ns: Option<i64>,
    /// Backend-specific `ETag` or filesystem inode identifier, if available.
    pub etag_or_inode: Option<String>,
    /// Optional SHA-256 digest of the object's raw bytes.
    pub content_sha256: Option<[u8; 32]>,
}
