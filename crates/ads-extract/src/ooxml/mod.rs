//! Pure-Rust streaming OOXML extractors (`XLSX`, `DOCX`, `PPTX`) with `SpillToDisk`
//! `xl/sharedStrings.xml`, parallel `&self` `ZipArchive` sheet reading, canonical logical UTF-8
//! text streams, and recursive `word/embeddings/*` extraction.

mod text_parts;
mod xlsx;

use crate::archive::QuotaLimitedReader;
use crate::context::ExtractContext;
use crate::contracts::ExtractError;
use crate::office::{has_xml_ext, map_xml_error};

pub use text_parts::{DocxExtractor, PptxExtractor};
#[allow(unused_imports)]
pub(crate) use text_parts::{
    OoxmlPartDialect, OoxmlTextState, collect_docx_xml_parts, collect_pptx_xml_parts,
    extract_ooxml_text_part_to_sink,
};
pub use xlsx::{SharedStringTable, XlsxExtractor};
#[allow(unused_imports)]
pub(crate) use xlsx::{
    XlsxAuxPartKind, XlsxAuxXmlParser, XlsxCellType, classify_xlsx_aux_part,
    collect_xlsx_aux_parts, extract_xlsx_aux_part_to_sink, parse_cell_attrs, parse_row_attr,
};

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
