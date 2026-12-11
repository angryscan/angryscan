//! Pure-Rust streaming OOXML extractors (`XLSX`, `DOCX`, `PPTX`) with `SpillToDisk`
//! `xl/sharedStrings.xml`, parallel `&self` `ZipArchive` sheet reading, canonical logical UTF-8
//! text streams, and recursive `word/embeddings/*` extraction.

mod text_parts;
mod xlsx;

use crate::archive::QuotaLimitedReader;
use crate::context::ExtractContext;
use crate::contracts::ExtractError;
use crate::office::map_xml_error;

pub use text_parts::{DocxExtractor, PptxExtractor};
pub use xlsx::{SharedStringTable, XlsxExtractor};

pub(crate) fn has_xml_ext(name: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"))
}

pub(crate) fn classify_quota_xml_error<R: std::io::Read>(
    err: quick_xml::Error,
    reader: &QuotaLimitedReader<'_, R>,
    ctx: &ExtractContext<'_>,
) -> ExtractError {
    if ctx.is_cancelled() {
        return ExtractError::Cancelled;
    }
    if let quick_xml::Error::Io(ref io_err) = err {
        return reader.classify_error(io_err);
    }
    map_xml_error(err)
}
