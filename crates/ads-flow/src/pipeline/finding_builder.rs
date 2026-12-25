//! `FindingRecord` construction, locator segment narrowing, and scan output staging.

use ads_detect::{Finding, ScanOutput};
use ads_extract::{OffsetMap, OwnedRecordField};
use ads_mask::mask_str_with_label;
use ads_sink::{FindingRecord, SinkError};
use ads_types::{
    DetectorId, FindingFlags, IncludeRawValues, Locator, LocatorSegment, MaskedPreview,
    NORMALIZER_VERSION_V1, Normalizer, Severity, compute_value_hmac,
};

use super::config::{ContextStorePolicy, PipelineShared};
use super::context::{
    ContextSpan, ContextSpanIndex, FieldsContextBuffer, build_sanitized_context_with_index,
    mask_config_for_detector,
};
use super::extract_sink::{FindingsStageTarget, ObjectScanAccum};

#[allow(clippy::too_many_arguments)]
pub(super) fn record_scan_output_for_text(
    object_id: u64,
    source_uri: &str,
    text: &str,
    base_segments: &[LocatorSegment],
    base_offset: Option<u64>,
    offset_map: Option<&OffsetMap>,
    output: ScanOutput,
    shared: &PipelineShared<'_>,
    target: &mut FindingsStageTarget<'_, '_>,
) -> Result<(), SinkError> {
    target.push_faults(output.plugin_faults)?;
    let hits = u64::try_from(output.findings.len()).unwrap_or(u64::MAX);
    target.add_preliminary_hits(hits);

    let span_index = match shared.config.context_store_policy {
        ContextStorePolicy::Off => None,
        ContextStorePolicy::SanitizedAllFindings { .. } => Some(ContextSpanIndex::new(
            output
                .findings
                .iter()
                .map(|f| ContextSpan {
                    start: f.start,
                    end: f.end,
                    detector_id: f.detector_id,
                })
                .collect(),
        )),
    };

    for finding in output.findings {
        let matched_raw = &text[finding.start..finding.end];
        let sanitized_context = match (shared.config.context_store_policy, &span_index) {
            (ContextStorePolicy::SanitizedAllFindings { radius_chars }, Some(index)) => {
                Some(build_sanitized_context_with_index(
                    text,
                    finding.start,
                    finding.end,
                    finding.detector_id,
                    index,
                    radius_chars,
                    &shared.plan,
                ))
            }
            _ => None,
        };
        let segments = build_text_finding_segments(
            text.len(),
            base_segments,
            base_offset,
            offset_map,
            &finding,
        );
        let record = build_finding_record(
            object_id,
            source_uri,
            segments,
            matched_raw,
            finding.detector_id,
            &finding.detector_key,
            finding.severity,
            finding.flags,
            finding.confidence_bp,
            sanitized_context,
            shared,
        );
        target.push_finding(record)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_scan_output_for_fields(
    object_id: u64,
    source_uri: &str,
    fields: &[OwnedRecordField],
    output: ScanOutput,
    shared: &PipelineShared<'_>,
    target: &mut FindingsStageTarget<'_, '_>,
) -> Result<(), SinkError> {
    target.push_faults(output.plugin_faults)?;
    let hits = u64::try_from(output.findings.len()).unwrap_or(u64::MAX);
    target.add_preliminary_hits(hits);

    let fields_ctx = match shared.config.context_store_policy {
        ContextStorePolicy::SanitizedAllFindings { .. } if !output.findings.is_empty() => {
            Some(FieldsContextBuffer::new(fields, &output.findings))
        }
        ContextStorePolicy::Off | ContextStorePolicy::SanitizedAllFindings { .. } => None,
    };

    for finding in output.findings {
        let field_idx = usize::try_from(finding.field_index.unwrap_or(0)).unwrap_or(0);
        let Some(field) = fields.get(field_idx) else {
            continue;
        };
        let matched_raw = &field.value[finding.start..finding.end];
        let sanitized_context = match (shared.config.context_store_policy, &fields_ctx) {
            (ContextStorePolicy::SanitizedAllFindings { radius_chars }, Some(ctx)) => {
                Some(ctx.sanitize_for_finding(&finding, field_idx, radius_chars, &shared.plan))
            }
            _ => None,
        };
        let segments = build_field_finding_segments(field, &finding);
        let record = build_finding_record(
            object_id,
            source_uri,
            segments,
            matched_raw,
            finding.detector_id,
            &finding.detector_key,
            finding.severity,
            finding.flags,
            finding.confidence_bp,
            sanitized_context,
            shared,
        );
        target.push_finding(record)?;
    }
    Ok(())
}

pub(crate) fn update_accum(stats: &mut ObjectScanAccum, record: &FindingRecord) {
    stats.record_finding(record.detector_id, record.value_hmac, record.severity);
}

pub(crate) fn is_utf8_span_leaf(seg: Option<&LocatorSegment>) -> bool {
    matches!(
        seg,
        Some(
            LocatorSegment::SpreadsheetCell { .. }
                | LocatorSegment::JsonPath { .. }
                | LocatorSegment::DocumentPage { .. }
                | LocatorSegment::ArchiveEntry { .. }
        )
    )
}

fn is_csv_escaped_cell_locator(segs: &[LocatorSegment]) -> bool {
    matches!(
        segs.iter().rev().nth(1),
        Some(LocatorSegment::SpreadsheetCell { sheet, .. }) if sheet == "csv"
    )
}

pub(crate) fn is_xml_element_range_locator(segs: &[LocatorSegment]) -> bool {
    matches!(segs.last(), Some(LocatorSegment::FileByteRange { .. }))
        && matches!(
            segs.iter().rev().nth(1),
            Some(LocatorSegment::JsonPath { .. })
        )
}

fn narrow_trailing_file_byte_range(
    segs: &mut [LocatorSegment],
    utf8_len: usize,
    base_offset: Option<u64>,
    offset_map: Option<&OffsetMap>,
    finding: &Finding,
) {
    let Some(LocatorSegment::FileByteRange { start, end }) = segs.last_mut() else {
        return;
    };
    if let Some(map) = offset_map {
        if let Some((raw_start, raw_end)) = map.try_map_utf8_span_to_raw(finding.start, finding.end)
        {
            *start = raw_start;
            *end = raw_end;
        }
        return;
    }
    let utf8_len_u64 = u64::try_from(utf8_len).unwrap_or(u64::MAX);
    if end.saturating_sub(*start) == utf8_len_u64 {
        let abs_base = base_offset.unwrap_or(*start);
        let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
        let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
        *start = abs_base.saturating_add(f_start);
        *end = abs_base.saturating_add(f_end);
    }
}

pub(super) fn build_text_finding_segments(
    chunk_len: usize,
    base_segments: &[LocatorSegment],
    base_offset: Option<u64>,
    offset_map: Option<&OffsetMap>,
    finding: &Finding,
) -> Vec<LocatorSegment> {
    let mut segs = base_segments.to_vec();
    let is_external = finding.flags.contains(FindingFlags::EXTERNAL_ANALYZER);
    if is_csv_escaped_cell_locator(&segs) || is_xml_element_range_locator(&segs) {
        if is_external {
            let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
            let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
            segs.push(LocatorSegment::Utf8Span {
                start: f_start,
                end: f_end,
            });
        }
        return segs;
    }
    narrow_trailing_file_byte_range(&mut segs, chunk_len, base_offset, offset_map, finding);
    if is_external && is_utf8_span_leaf(segs.last()) {
        let leaf_base = if offset_map.is_none() {
            base_offset.unwrap_or(0)
        } else {
            0
        };
        let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
        let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
        segs.push(LocatorSegment::Utf8Span {
            start: leaf_base.saturating_add(f_start),
            end: leaf_base.saturating_add(f_end),
        });
    }
    segs
}

pub(super) fn build_field_finding_segments(
    field: &OwnedRecordField,
    finding: &Finding,
) -> Vec<LocatorSegment> {
    let mut segs = field.locator_segments.clone();
    let is_external = finding.flags.contains(FindingFlags::EXTERNAL_ANALYZER);
    if is_csv_escaped_cell_locator(&segs) || is_xml_element_range_locator(&segs) {
        if is_external {
            let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
            let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
            segs.push(LocatorSegment::Utf8Span {
                start: f_start,
                end: f_end,
            });
        }
        return segs;
    }
    if let Some(LocatorSegment::DbRecord { byte_range, .. }) = segs.last_mut() {
        let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
        let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
        let utf8_len_u64 = u64::try_from(field.value.len()).unwrap_or(u64::MAX);
        *byte_range = match *byte_range {
            Some((base_start, base_end)) if base_end.saturating_sub(base_start) == utf8_len_u64 => {
                Some((
                    base_start.saturating_add(f_start),
                    base_start.saturating_add(f_end),
                ))
            }
            _ => Some((f_start, f_end)),
        };
        return segs;
    }
    narrow_trailing_file_byte_range(
        &mut segs,
        field.value.len(),
        None,
        field.offset_map.as_ref(),
        finding,
    );
    if is_external && is_utf8_span_leaf(segs.last()) {
        let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
        let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
        segs.push(LocatorSegment::Utf8Span {
            start: f_start,
            end: f_end,
        });
    }
    segs
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_finding_record(
    object_id: u64,
    source_uri: &str,
    segments: Vec<LocatorSegment>,
    matched_raw: &str,
    detector_id: DetectorId,
    detector_key: &str,
    severity: Severity,
    flags: FindingFlags,
    confidence_bp: u16,
    sanitized_context: Option<String>,
    shared: &PipelineShared<'_>,
) -> FindingRecord {
    let (normalizer, normalizer_version): (Normalizer, u16) =
        if let Some(resolved) = shared.plan.detector(detector_id) {
            (
                resolved.detector.normalizer,
                resolved.detector.normalizer_version,
            )
        } else if let Some(sig) = shared.plan.user_signature(detector_id) {
            let normalizer = if sig.case_insensitive {
                Normalizer::UnicodeLowerCollapseWs
            } else {
                Normalizer::Raw
            };
            (normalizer, NORMALIZER_VERSION_V1)
        } else if let Some(regex) = shared.plan.user_regex(detector_id) {
            (regex.normalizer(), NORMALIZER_VERSION_V1)
        } else if let Some(dict) = shared.plan.user_dictionary(detector_id) {
            let normalizer = if dict.case_insensitive {
                Normalizer::UnicodeLowerCollapseWs
            } else {
                Normalizer::Raw
            };
            (normalizer, NORMALIZER_VERSION_V1)
        } else {
            (Normalizer::Raw, NORMALIZER_VERSION_V1)
        };
    let mask_cfg = mask_config_for_detector(&shared.plan, detector_id);

    let norm_val = normalizer.normalize(matched_raw);
    let value_hmac = compute_value_hmac(
        &shared.config.master_key,
        &shared.key_id,
        detector_key,
        normalizer_version,
        norm_val.as_bytes(),
    );
    let masked_preview = MaskedPreview::new(mask_str_with_label(
        matched_raw,
        mask_cfg.as_ref(),
        detector_key,
    ));
    let raw_value = match shared.config.include_raw_values {
        IncludeRawValues::Disabled => None,
        IncludeRawValues::Enabled => Some(String::from(matched_raw)),
    };

    FindingRecord {
        object_id,
        detector_id,
        severity,
        flags,
        value_hmac,
        masked_preview,
        locator: Locator::new(source_uri, segments),
        confidence_bp,
        detector_key: String::from(detector_key),
        normalizer,
        normalizer_version,
        raw_value,
        sanitized_context,
    }
}
