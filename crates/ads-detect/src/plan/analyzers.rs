//! External `AnalyzerBackend` invocation, window slice alignment, and span signal matching.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use ads_types::DetectorId;

use crate::contracts::{AnalyzerBackend, ExternalSpanSignal, RecordField};
use crate::plan_common::FaultTracker;

use super::DetectionPlan;

pub(super) struct ActiveExternalSignal<'a> {
    pub(super) sig: &'a ExternalSpanSignal,
    pub(super) detector_id: DetectorId,
    pub(super) ext_llr: f64,
    pub(super) matched: bool,
}

pub(super) fn prepare_active_signals<'a>(
    plan: &DetectionPlan,
    signals: &'a [ExternalSpanSignal],
    text: &str,
    field_index: Option<u32>,
) -> Vec<ActiveExternalSignal<'a>> {
    if signals.is_empty() {
        return Vec::new();
    }
    let pack_count = plan.inner.inputs.detectors.len();
    let mut active = Vec::new();
    for sig in signals {
        if sig.field_index != field_index {
            continue;
        }
        if sig.start > sig.end
            || sig.end > text.len()
            || !text.is_char_boundary(sig.start)
            || !text.is_char_boundary(sig.end)
        {
            continue;
        }
        let Some(detector_id) = plan.find_detector(&sig.detector_key) else {
            continue;
        };
        if detector_id.as_usize() >= pack_count {
            continue;
        }
        if !sig.external_llr.is_finite() || sig.external_llr <= 0.0 {
            continue;
        }
        let det = &plan.inner.inputs.detectors[detector_id.as_usize()].detector;
        let allow_standalone = det.external.as_ref().is_some_and(|e| e.allow_standalone);
        if det.scoring.external_llr_weight == 0.0 && !allow_standalone {
            continue;
        }
        active.push(ActiveExternalSignal {
            sig,
            detector_id,
            ext_llr: sig.external_llr,
            matched: false,
        });
    }
    active
}

#[inline]
fn signal_matches_span(sig: &ExternalSpanSignal, span_start: usize, span_end: usize) -> bool {
    let ov_start = span_start.max(sig.start);
    let ov_end = span_end.min(sig.end);
    let inter = ov_end.saturating_sub(ov_start);
    if inter == 0 {
        return false;
    }
    let union_start = span_start.min(sig.start);
    let union_end = span_end.max(sig.end);
    let union = union_end.saturating_sub(union_start);
    let matches_iou = (inter as u128).saturating_mul(2) >= (union as u128);
    let matches_boost_contains = sig.boost_only && sig.start >= span_start && sig.end <= span_end;
    matches_iou || matches_boost_contains
}

pub(super) fn mark_matching_signals_absorbed(
    active_signals: &mut [ActiveExternalSignal<'_>],
    detector_id: DetectorId,
    span_start: usize,
    span_end: usize,
) {
    for item in active_signals.iter_mut() {
        if item.detector_id == detector_id && signal_matches_span(item.sig, span_start, span_end) {
            item.matched = true;
        }
    }
}

pub(super) fn match_external_llr(
    active_signals: &[ActiveExternalSignal<'_>],
    detector_id: DetectorId,
    span_start: usize,
    span_end: usize,
) -> (f64, bool) {
    if active_signals.is_empty() {
        return (0.0, false);
    }
    let mut best: Option<(bool, usize, f64)> = None;
    for item in active_signals {
        if item.detector_id != detector_id {
            continue;
        }
        if !signal_matches_span(item.sig, span_start, span_end) {
            continue;
        }
        let ov_start = span_start.max(item.sig.start);
        let ov_end = span_end.min(item.sig.end);
        let inter = ov_end.saturating_sub(ov_start);
        let is_exact = item.sig.start == span_start && item.sig.end == span_end;
        let cand = (is_exact, inter, item.ext_llr);
        let replace = match best {
            None => true,
            Some((b_exact, b_len, b_llr)) => {
                (is_exact, inter) > (b_exact, b_len)
                    || ((is_exact, inter) == (b_exact, b_len)
                        && item.ext_llr.total_cmp(&b_llr).is_gt())
            }
        };
        if replace {
            best = Some(cand);
        }
    }
    best.map_or((0.0, false), |(_, _, llr)| (llr, true))
}

#[allow(clippy::similar_names)]
pub(super) fn select_deduped_standalone_signals<'a>(
    plan: &DetectionPlan,
    active_signals: &'a [ActiveExternalSignal<'a>],
    text: &str,
    standalone_core: Option<&Range<usize>>,
    is_bof: bool,
    is_eof: bool,
) -> Vec<&'a ActiveExternalSignal<'a>> {
    let mut best_by_span: BTreeMap<(DetectorId, usize, usize), &'a ActiveExternalSignal<'a>> =
        BTreeMap::new();
    for item in active_signals {
        if item.matched || item.sig.boost_only || item.ext_llr <= 0.0 {
            continue;
        }
        let det = &plan.inner.inputs.detectors[item.detector_id.as_usize()].detector;
        if !det.external.as_ref().is_some_and(|e| e.allow_standalone) {
            continue;
        }
        let start = item.sig.start;
        let end = item.sig.end;
        if start >= end
            || end > text.len()
            || !text.is_char_boundary(start)
            || !text.is_char_boundary(end)
        {
            continue;
        }
        if let Some(core) = standalone_core
            && !(start >= core.start && start < core.end)
        {
            continue;
        }
        if !det
            .boundary
            .check_boundaries(text, start, end, is_bof, is_eof)
        {
            continue;
        }
        let key = (item.detector_id, start, end);
        match best_by_span.get_mut(&key) {
            Some(existing) => {
                if item.ext_llr.total_cmp(&existing.ext_llr).is_gt() {
                    *existing = item;
                }
            }
            None => {
                best_by_span.insert(key, item);
            }
        }
    }
    best_by_span.into_values().collect()
}

pub(super) const ANALYZER_LEFT_PAD_BYTES: usize = 128;
pub(super) const ANALYZER_MIN_RIGHT_PAD_BYTES: usize = 128;
const ANALYZER_WORD_ALIGN_MAX_BYTES: usize = 64;

pub(super) fn compute_analyzer_slice_bounds(
    text: &str,
    core_range: &Range<usize>,
    max_standalone_match_bytes: usize,
) -> Range<usize> {
    let slice_start = if core_range.start == 0 {
        0
    } else {
        let raw_left = core_range.start.saturating_sub(ANALYZER_LEFT_PAD_BYTES);
        let mut pos = raw_left;
        while pos < core_range.start && !text.is_char_boundary(pos) {
            pos += 1;
        }
        if pos > 0
            && pos < core_range.start
            && text[..pos]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
        {
            while pos < core_range.start {
                let Some(ch) = text[pos..core_range.start].chars().next() else {
                    break;
                };
                if !ch.is_alphanumeric() {
                    break;
                }
                pos += ch.len_utf8();
            }
        }
        pos
    };

    let right_pad = ANALYZER_MIN_RIGHT_PAD_BYTES.max(max_standalone_match_bytes);
    let raw_right = core_range.end.saturating_add(right_pad).min(text.len());
    let slice_end = if raw_right >= text.len() {
        text.len()
    } else {
        let mut pos = raw_right;
        while pos < text.len() && !text.is_char_boundary(pos) {
            pos += 1;
        }
        let limit = pos
            .saturating_add(ANALYZER_WORD_ALIGN_MAX_BYTES)
            .min(text.len());
        if pos > 0
            && pos < limit
            && text[..pos]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
        {
            while pos < limit {
                let Some(ch) = text[pos..].chars().next() else {
                    break;
                };
                if !ch.is_alphanumeric() || pos.saturating_add(ch.len_utf8()) > limit {
                    break;
                }
                pos += ch.len_utf8();
            }
        }
        pos
    };

    slice_start..slice_end
}

pub(super) fn run_analyzers_window_slice(
    plan: &DetectionPlan,
    analyzers: &[Arc<dyn AnalyzerBackend>],
    window_text: &str,
    core_range: &Range<usize>,
    tracker: &FaultTracker<'_>,
) -> Vec<ExternalSpanSignal> {
    if analyzers.is_empty() {
        return Vec::new();
    }
    let slice_range =
        compute_analyzer_slice_bounds(window_text, core_range, plan.max_standalone_match_bytes());
    let slice_text = &window_text[slice_range.clone()];
    let mut signals = run_analyzers_text(analyzers, slice_text, tracker);
    signals.retain(|sig| sig.start <= sig.end && sig.end <= slice_text.len());
    if slice_range.start > 0 {
        for sig in &mut signals {
            sig.start = sig.start.saturating_add(slice_range.start);
            sig.end = sig.end.saturating_add(slice_range.start);
        }
    }
    signals
}

pub(super) fn run_analyzers_text(
    analyzers: &[Arc<dyn AnalyzerBackend>],
    text: &str,
    tracker: &FaultTracker<'_>,
) -> Vec<ExternalSpanSignal> {
    if analyzers.is_empty() {
        return Vec::new();
    }
    let mut signals = Vec::new();
    for analyzer in analyzers {
        let out = analyzer.analyze_text(text);
        if let Some(fault) = out.fault {
            tracker.record_fault(fault);
        }
        signals.extend(out.signals);
    }
    signals
}

pub(super) fn run_analyzers_record(
    analyzers: &[Arc<dyn AnalyzerBackend>],
    fields: &[RecordField<'_>],
    tracker: &FaultTracker<'_>,
) -> Vec<ExternalSpanSignal> {
    if analyzers.is_empty() {
        return Vec::new();
    }
    let mut signals = Vec::new();
    for analyzer in analyzers {
        let out = analyzer.analyze_record(fields);
        if let Some(fault) = out.fault {
            tracker.record_fault(fault);
        }
        signals.extend(out.signals);
    }
    signals
}
