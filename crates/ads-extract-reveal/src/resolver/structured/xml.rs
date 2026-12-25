//! Read-only format-aware resolver for `XML`.

use ads_reveal::{LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta};

use ads_extract::locate::{StructuredPathFormat, visit_structured_path};
use ads_extract::source::RandomAccessSource;

use super::super::verify_util::CatalogRule;
use super::{BestCandidate, last_member_from_json_path};

/// Resolves `XML` (`[JsonPath]` or `[JsonPath, FileByteRange]`).
pub(crate) fn resolve_xml_from_source(
    source: &dyn RandomAccessSource,
    json_path: &str,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let mut best = BestCandidate::empty();
    let mut abort_outcome: Option<Box<ResolveOutcome>> = None;
    if let Err(e) = visit_structured_path(
        source,
        req.encoding.as_deref(),
        StructuredPathFormat::Xml,
        json_path,
        &mut |scalar, is_cell| match best.update_from_text(scalar, is_cell, req, rule, master_key) {
            Ok(stop) => stop,
            Err(outcome) => {
                abort_outcome = Some(outcome);
                true
            }
        },
    ) {
        return ResolveOutcome::IoError(e.to_string());
    }
    if let Some(outcome) = abort_outcome {
        return *outcome;
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from("xml")),
        column_name: last_member_from_json_path(json_path),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    best.into_outcome(meta)
}
