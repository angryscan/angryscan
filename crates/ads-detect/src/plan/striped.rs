//! Striped overlapping-window text scanning and single-window stream candidate scanning.

use std::ops::Range;
use std::sync::Arc;

use ads_types::split_utf8_overlap_windows;
use ads_validate::CustomValidator;

use crate::contracts::{AnalyzerBackend, ScanOutput, ScanProfile, WindowScanOutput, WindowSlice};
use crate::error::DetectError;
use crate::plan_common::{FaultTracker, materialize_findings};
use crate::resolver::{StreamCandidate, resolve_closed_components_before};

use super::analyzers::{
    ANALYZER_LEFT_PAD_BYTES, ANALYZER_MIN_RIGHT_PAD_BYTES, run_analyzers_window_slice,
};
use super::scan_text::{collect_window_text_candidates, scan_text_with_analyzers};
use super::{DetectionPlan, DetectionScratch};

/// Scans `text` in UTF-8-aligned overlapping `core_range` stripes using [`ScanProfile::Balanced`].
pub fn scan_text_striped(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    stripe_size: usize,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scan_text_striped_with_profile(
        plan,
        scratch,
        text,
        stripe_size,
        ScanProfile::Balanced,
        custom_validator,
    )
}

/// Scans `text` in UTF-8-aligned overlapping `core_range` stripes under the given [`ScanProfile`].
pub fn scan_text_striped_with_profile(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    stripe_size: usize,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scan_text_striped_with_analyzers(
        plan,
        scratch,
        text,
        stripe_size,
        profile,
        custom_validator,
        &[],
    )
}

/// Scans `text` in UTF-8-aligned overlapping `core_range` stripes under [`ScanProfile`],
/// running external [`AnalyzerBackend`]s per window.
#[allow(clippy::too_many_arguments)]
pub fn scan_text_striped_with_analyzers(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    stripe_size: usize,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<ScanOutput, DetectError> {
    if text.is_empty() {
        return scan_text_with_analyzers(plan, scratch, text, profile, custom_validator, analyzers);
    }

    scratch.ensure_plan(plan)?;
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    let (left_ctx, match_bytes) = if analyzers.is_empty() {
        (plan.max_left_ctx(), plan.max_match_bytes())
    } else {
        (
            plan.max_left_ctx().max(ANALYZER_LEFT_PAD_BYTES),
            plan.max_match_bytes()
                .max(ANALYZER_MIN_RIGHT_PAD_BYTES)
                .max(plan.max_standalone_match_bytes()),
        )
    };
    let windows = split_utf8_overlap_windows(
        text.as_bytes(),
        stripe_size,
        left_ctx,
        match_bytes,
        plan.max_right_ctx(),
    );

    let mut findings = Vec::new();
    let window_count = windows.len();
    for (idx, window) in windows.iter().enumerate() {
        let window_text = &text[window.window_start..window.window_end];
        let core_range =
            (window.core_start - window.window_start)..(window.core_end - window.window_start);
        let signals =
            run_analyzers_window_slice(plan, analyzers, window_text, &core_range, &tracker);
        collect_window_text_candidates(
            plan,
            scratch,
            window_text,
            window.window_start,
            core_range,
            window.is_bof,
            window.is_eof,
            profile,
            &tracker,
            &signals,
            None,
        )?;
        let flush_cutoff = (idx + 1 < window_count).then_some(window.core_end);
        let flushed = resolve_closed_components_before(
            &mut scratch.candidates,
            &mut scratch.accepted_spans,
            flush_cutoff,
            |id| plan.detector_key(id).unwrap_or_default(),
        );
        scratch.charge_working_bytes(flushed.working_bytes())?;
        findings.extend(materialize_findings(&plan.inner.inputs, flushed.winners));
    }

    Ok(ScanOutput {
        findings,
        plugin_faults: tracker.into_faults(),
    })
}

fn validate_window_slice(window: &WindowSlice<'_>) -> Result<Range<usize>, DetectError> {
    let meta = window.window;
    if meta.window_start > meta.window_end {
        return Err(DetectError::InvalidArgument(format!(
            "invalid window range: window_start ({}) > window_end ({})",
            meta.window_start, meta.window_end
        )));
    }
    let expected_len = meta.window_end - meta.window_start;
    let actual_len = u64::try_from(window.bytes.len()).map_err(|_| {
        DetectError::InvalidArgument(String::from("window slice length does not fit in u64"))
    })?;
    if actual_len != expected_len {
        return Err(DetectError::InvalidArgument(format!(
            "window slice length mismatch: bytes.len() ({actual_len}) != window_len() ({expected_len})"
        )));
    }
    if meta.core_start < meta.window_start {
        return Err(DetectError::InvalidArgument(format!(
            "invalid core range: core_start ({}) < window_start ({})",
            meta.core_start, meta.window_start
        )));
    }
    if meta.core_end > meta.window_end {
        return Err(DetectError::InvalidArgument(format!(
            "invalid core range: core_end ({}) > window_end ({})",
            meta.core_end, meta.window_end
        )));
    }
    if meta.core_start > meta.core_end {
        return Err(DetectError::InvalidArgument(format!(
            "invalid core range: core_start ({}) > core_end ({})",
            meta.core_start, meta.core_end
        )));
    }

    let core_start_rel = usize::try_from(meta.core_start - meta.window_start).map_err(|_| {
        DetectError::InvalidArgument(String::from("core_start offset does not fit in usize"))
    })?;
    let core_end_rel = usize::try_from(meta.core_end - meta.window_start).map_err(|_| {
        DetectError::InvalidArgument(String::from("core_end offset does not fit in usize"))
    })?;

    if !window.bytes.is_char_boundary(core_start_rel)
        || !window.bytes.is_char_boundary(core_end_rel)
    {
        return Err(DetectError::InvalidArgument(String::from(
            "core_start/core_end must lie on UTF-8 character boundaries",
        )));
    }

    Ok(core_start_rel..core_end_rel)
}

/// Scans a single UTF-8 [`WindowSlice`] independently using [`DetectionScratch`] without
/// performing cross-window conflict resolution, returning owned `u64`-offset [`StreamCandidate`]s.
pub fn scan_window_candidates(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    window: WindowSlice<'_>,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<WindowScanOutput, DetectError> {
    scan_window_candidates_with_analyzers(plan, scratch, window, profile, custom_validator, &[])
}

/// Scans a single UTF-8 [`WindowSlice`] independently using [`DetectionScratch`] and external
/// [`AnalyzerBackend`]s without performing cross-window conflict resolution.
pub fn scan_window_candidates_with_analyzers(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    window: WindowSlice<'_>,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<WindowScanOutput, DetectError> {
    scan_window_candidates_with_analyzers_and_core(
        plan,
        scratch,
        window,
        None,
        profile,
        custom_validator,
        analyzers,
    )
}

/// Scans a single UTF-8 [`WindowSlice`] independently using [`DetectionScratch`] and external
/// [`AnalyzerBackend`]s, allowing callers (such as `PendingTailState`) to pass a tighter
/// `analyzer_core_range` (`core_start_rel..core_end_rel`) separately from the full window used
/// for regex context and neighbor masking.
///
/// When `analyzer_core_range` is `Some`, external analyzers are invoked on a bounded UTF-8 slice
/// around `analyzer_core_range` (`left_pad <= 128 B`, `right_pad = max(128, plan.max_standalone_match_bytes())`),
/// returned signals are shifted back into full-window coordinates, and candidate ownership (both
/// regex and standalone ML, deduplicated by `(detector_id, start, end)`) is governed by
/// `window.window.core_start..window.window.core_end`. Callers that pass a full-window core (such
/// as `PendingTailState` for `SanitizedAllFindings` neighbor masking) therefore receive standalone
/// ML candidates from the analyzer's left/right padding and filter emitted candidates to their own
/// emission core range.
pub fn scan_window_candidates_with_analyzers_and_core(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    window: WindowSlice<'_>,
    analyzer_core_range: Option<Range<usize>>,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<WindowScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    let core_range = validate_window_slice(&window)?;
    let analyzer_core = match analyzer_core_range {
        Some(r) => {
            if r.start > r.end
                || r.end > window.bytes.len()
                || !window.bytes.is_char_boundary(r.start)
                || !window.bytes.is_char_boundary(r.end)
            {
                return Err(DetectError::InvalidArgument(String::from(
                    "analyzer_core_range must be a valid UTF-8 sub-range within window.bytes",
                )));
            }
            r
        }
        None => core_range.clone(),
    };
    scratch.reset();

    if core_range.is_empty()
        && !(window.bytes.is_empty() && window.window.is_bof && window.window.is_eof)
    {
        return Ok(WindowScanOutput::default());
    }

    let tracker = FaultTracker::new(custom_validator);
    let signals =
        run_analyzers_window_slice(plan, analyzers, window.bytes, &analyzer_core, &tracker);
    collect_window_text_candidates(
        plan,
        scratch,
        window.bytes,
        0,
        core_range,
        window.window.is_bof,
        window.window.is_eof,
        profile,
        &tracker,
        &signals,
        None,
    )?;

    let window_start = window.window.window_start;
    let mut candidates = Vec::with_capacity(scratch.candidates.len());
    for cand in scratch.candidates.drain(..) {
        let local_start = u64::try_from(cand.start).map_err(|_| {
            DetectError::InvalidArgument(String::from("candidate start does not fit in u64"))
        })?;
        let local_end = u64::try_from(cand.end).map_err(|_| {
            DetectError::InvalidArgument(String::from("candidate end does not fit in u64"))
        })?;
        let abs_start = window_start.checked_add(local_start).ok_or_else(|| {
            DetectError::InvalidArgument(String::from("candidate start overflows u64"))
        })?;
        let abs_end = window_start.checked_add(local_end).ok_or_else(|| {
            DetectError::InvalidArgument(String::from("candidate end overflows u64"))
        })?;
        let is_eof_empty = cand.start == cand.end
            && cand.start == window.bytes.len()
            && window.window.is_eof
            && window.window.core_end == window.window.window_end
            && (window.window.core_start < window.window.core_end
                || (window.bytes.is_empty() && window.window.is_bof));
        if !window.window.contains_match_start(abs_start) && !is_eof_empty {
            continue;
        }
        candidates.push(StreamCandidate {
            detector_id: cand.detector_id,
            severity: cand.severity,
            field_index: cand.field_index,
            flags: cand.flags,
            validator_strength: cand.strength,
            start: abs_start,
            end: abs_end,
            confidence: cand.confidence,
            confidence_bp: cand.confidence_bp,
        });
    }

    Ok(WindowScanOutput {
        candidates,
        plugin_faults: tracker.into_faults(),
    })
}
