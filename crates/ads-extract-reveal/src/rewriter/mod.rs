//! Format-aware transactional rewriters (`CSV`, `XLSX`, `DOCX`) implementing
//! [`ads_reveal::FormatRewriter`] atop `TransactionalMasker::run_transactional_rewrite`
//! and the pure-Rust ZIP64 writer in [`ads_extract::zip`].

pub mod csv;
pub mod docx;
mod ooxml_util;
pub mod xlsx;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use ads_engine_rust::{
    DEFAULT_SCRATCH_MAX_BYTES, EngineProgram, EngineScratch, RuleInput, ScanWindowContext,
    UserDictionaryInput, UserSignatureInput,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::Detector;
use ads_reveal::{
    DetectorCatalog, FormatRewriter, KeyLookup, LedgerMasterKey, MaskConfig, MaskDispatcher,
    MaskItem, MaskOptions, MaskOutcome, SpanVerifyStatus, UserDictionarySpec, UserRegexSpec,
    UserSignatureSpec, apply_mask_for_detector,
};
use ads_types::{FindingFlags, Hmac256};
use ads_validate::{CustomValidator, DictionaryProvider, InMemoryDictionaryProvider};
use zeroize::Zeroizing;

use crate::resolver::{CatalogRule, lookup_rule, verify_utf8_span_window};

pub use csv::CsvFormatRewriter;
pub use docx::DocxFormatRewriter;
pub use xlsx::XlsxFormatRewriter;

const NON_GOAL_EXTENSIONS: &[&str] = &[
    "html", "htm", "xhtml", "pdf", "ods", "odt", "odp", "json", "jsonl", "ndjson", "yaml", "yml",
    "xml", "zip", "tar", "gz", "bz2", "zst", "tgz", "tbz2", "tzst", "pptx", "pptm", "potx", "potm",
    "xlsx", "xlsm", "xltx", "xltm", "docx", "docm", "dotx", "dotm", "csv", "tsv", "tab", "eml",
    "mbox", "rtf", "7z", "rar", "cab", "iso", "cpio", "epub", "sqlite", "sqlite3", "db", "parquet",
    "doc", "xls", "ppt", "msg", "ole2", "png", "tif", "tiff", "jpg", "jpeg", "bmp", "webp",
];

#[derive(Debug, Clone, Copy, Default)]
struct NonGoalExtensionRewriter;

fn has_non_goal_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            NON_GOAL_EXTENSIONS
                .iter()
                .any(|cand| ext.eq_ignore_ascii_case(cand))
        })
}

impl FormatRewriter for NonGoalExtensionRewriter {
    fn rewriter_name(&self) -> &'static str {
        "non-goal-guard"
    }

    fn is_rejection_guard(&self) -> bool {
        true
    }

    fn supports(&self, file_path: &Path, _items: &[MaskItem], _options: &MaskOptions<'_>) -> bool {
        has_non_goal_extension(file_path)
    }

    fn mask_batch(
        &self,
        _file_path: &Path,
        _items: &[MaskItem],
        _catalog: &dyn DetectorCatalog,
        _keys: &dyn KeyLookup,
        _options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        MaskOutcome::UnsupportedLocator
    }
}

pub(crate) fn default_rewriter_governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced))
}

/// Registers [`CsvFormatRewriter`], [`XlsxFormatRewriter`], and [`DocxFormatRewriter`]
/// (plus the M2b non-goal guard before [`ads_reveal::FlatFileRewriter`]) on `dispatcher`
/// with an explicit [`MemoryGovernor`] (`PoolKind::ContainerState`).
pub fn register_format_rewriters_with_governor(
    dispatcher: &mut MaskDispatcher,
    governor: Arc<MemoryGovernor>,
) {
    dispatcher.prepend_rewriter(Box::new(NonGoalExtensionRewriter));
    dispatcher.prepend_rewriter(Box::new(DocxFormatRewriter::with_governor(Arc::clone(
        &governor,
    ))));
    dispatcher.prepend_rewriter(Box::new(XlsxFormatRewriter::with_governor(governor)));
    dispatcher.prepend_rewriter(Box::new(CsvFormatRewriter::new()));
}

/// Registers [`CsvFormatRewriter`], [`XlsxFormatRewriter`], and [`DocxFormatRewriter`]
/// (plus the M2b non-goal guard before [`ads_reveal::FlatFileRewriter`]) on `dispatcher`.
pub fn register_format_rewriters(dispatcher: &mut MaskDispatcher) {
    register_format_rewriters_with_governor(dispatcher, default_rewriter_governor());
}

/// Builds a [`MaskDispatcher`] pre-configured with [`CsvFormatRewriter`],
/// [`XlsxFormatRewriter`], [`DocxFormatRewriter`], and [`ads_reveal::FlatFileRewriter`],
/// bounded by `governor` (`PoolKind::ContainerState`).
#[must_use]
pub fn default_mask_dispatcher_with_governor(governor: Arc<MemoryGovernor>) -> MaskDispatcher {
    let mut dispatcher = MaskDispatcher::new();
    register_format_rewriters_with_governor(&mut dispatcher, governor);
    dispatcher
}

/// Builds a [`MaskDispatcher`] pre-configured with [`CsvFormatRewriter`],
/// [`XlsxFormatRewriter`], [`DocxFormatRewriter`], and [`ads_reveal::FlatFileRewriter`].
#[must_use]
pub fn default_mask_dispatcher() -> MaskDispatcher {
    default_mask_dispatcher_with_governor(default_rewriter_governor())
}

pub(crate) type RewriteResult<T> = Result<T, Box<MaskOutcome>>;

#[inline]
pub(crate) fn abort_rewrite<T>(outcome: MaskOutcome) -> RewriteResult<T> {
    Err(Box::new(outcome))
}

pub(crate) struct PreparedTarget<'a> {
    pub(crate) rule: CatalogRule<'a>,
    pub(crate) master_key: LedgerMasterKey,
    pub(crate) expected_value_hmac: Hmac256,
    pub(crate) mask_config: MaskConfig,
    pub(crate) finding_flags: FindingFlags,
    pub(crate) utf8_span: Option<(u64, u64)>,
}

impl PreparedTarget<'_> {
    pub(crate) fn detector_key(&self) -> &str {
        self.rule.detector_key()
    }

    pub(crate) const fn is_external_analyzer(&self) -> bool {
        self.finding_flags.contains(FindingFlags::EXTERNAL_ANALYZER) || self.utf8_span.is_some()
    }
}

pub(crate) fn prepare_targets<'a>(
    items: &[MaskItem],
    catalog: &'a dyn DetectorCatalog,
    keys: &dyn KeyLookup,
) -> RewriteResult<Vec<PreparedTarget<'a>>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let rule = lookup_rule(catalog, &item.detector_key).map_err(|err| match *err {
            ads_reveal::ResolveOutcome::UnsupportedDetector => {
                Box::new(MaskOutcome::UnsupportedDetector)
            }
            ads_reveal::ResolveOutcome::DetectorNotFound => Box::new(MaskOutcome::DetectorNotFound),
            other => Box::new(MaskOutcome::IoError(format!(
                "unexpected rule lookup error: {other:?}"
            ))),
        })?;
        let Some(master_key) = keys.lookup_key(&item.key_id) else {
            return abort_rewrite(MaskOutcome::AbortedKeyUnavailable);
        };
        let mask_config = item.mask_config.unwrap_or_else(|| rule.mask_default());
        let (_, utf8_span) = ads_reveal::strip_trailing_utf8_span(&item.locator.segments);
        out.push(PreparedTarget {
            rule,
            master_key,
            expected_value_hmac: item.expected_value_hmac,
            mask_config,
            finding_flags: item.finding_flags,
            utf8_span,
        });
    }
    Ok(out)
}

pub(crate) fn has_overlapping_u64_ranges<I>(ranges: I) -> bool
where
    I: Iterator<Item = (u64, u64)>,
{
    let mut sorted: Vec<(u64, u64)> = ranges.collect();
    if sorted.len() < 2 {
        return false;
    }
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for pair in sorted.windows(2) {
        let (s1, e1) = pair[0];
        let (s2, e2) = pair[1];
        if (s1 == e1 && s2 == e2 && s1 == s2) || (s1 < e2 && s2 < e1) {
            return true;
        }
    }
    false
}

pub(crate) fn verify_utf8_span_for_mask(
    text: &str,
    span: std::ops::Range<usize>,
    is_at_start: bool,
    is_at_end: bool,
    target: &PreparedTarget<'_>,
    custom_validator: Option<&dyn CustomValidator>,
) -> RewriteResult<Zeroizing<String>> {
    let is_ext = target.is_external_analyzer();
    let max_match = target.rule.effective_max_match_bytes(is_ext);
    if span.start > span.end
        || span.end > text.len()
        || !text.is_char_boundary(span.start)
        || !text.is_char_boundary(span.end)
        || (span.end - span.start) > max_match
    {
        return abort_rewrite(if is_ext {
            MaskOutcome::AbortedUnverifiable
        } else {
            MaskOutcome::AbortedSourceModified
        });
    }

    let status = verify_utf8_span_window(
        text,
        span.clone(),
        is_at_start,
        is_at_end,
        target.rule,
        is_ext,
        custom_validator,
        &target.master_key,
        target.expected_value_hmac,
    )
    .map_err(|err| match *err {
        ads_reveal::ResolveOutcome::UnsupportedDetector => {
            Box::new(MaskOutcome::UnsupportedDetector)
        }
        ads_reveal::ResolveOutcome::DetectorNotFound => Box::new(MaskOutcome::DetectorNotFound),
        ads_reveal::ResolveOutcome::KeyUnavailable => Box::new(MaskOutcome::AbortedKeyUnavailable),
        ads_reveal::ResolveOutcome::IoError(msg) => Box::new(MaskOutcome::IoError(msg)),
        _ => Box::new(MaskOutcome::AbortedSourceModified),
    })?;

    match status {
        SpanVerifyStatus::Verified => Ok(Zeroizing::new(String::from(&text[span]))),
        SpanVerifyStatus::UnverifiedPluginError => {
            abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin)
        }
        SpanVerifyStatus::Unverifiable => abort_rewrite(MaskOutcome::AbortedUnverifiable),
        SpanVerifyStatus::NotAMatch
        | SpanVerifyStatus::BoundaryBroken
        | SpanVerifyStatus::ValueChanged => abort_rewrite(MaskOutcome::AbortedSourceModified),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedTextMatch {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) masked_value: Zeroizing<String>,
    pub(crate) target_index: usize,
}

struct CompiledTextMatcher<'a> {
    program: EngineProgram,
    rule_to_target_slots: Vec<Vec<usize>>,
    _phantom: std::marker::PhantomData<&'a ()>,
}

#[allow(clippy::too_many_lines)]
fn compile_text_matcher<'a>(
    targets: &[&PreparedTarget<'a>],
) -> RewriteResult<CompiledTextMatcher<'a>> {
    let mut det_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut det_entries: Vec<(&Detector, Option<&dyn DictionaryProvider>, Vec<usize>)> = Vec::new();
    let mut regex_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut regex_entries: Vec<(&UserRegexSpec, Vec<usize>)> = Vec::new();
    let mut sig_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut sig_entries: Vec<(&UserSignatureSpec, Vec<usize>)> = Vec::new();
    let mut dict_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dict_entries: Vec<(&UserDictionarySpec, Vec<usize>)> = Vec::new();

    for (slot_idx, target) in targets.iter().enumerate() {
        match target.rule {
            CatalogRule::Detector {
                detector,
                dictionaries,
            } => {
                if let Some(&idx) = det_slots.get(detector.key.as_str()) {
                    det_entries[idx].2.push(slot_idx);
                } else {
                    let idx = det_entries.len();
                    det_slots.insert(detector.key.as_str(), idx);
                    det_entries.push((detector, dictionaries, vec![slot_idx]));
                }
            }
            CatalogRule::UserRegex(regex) => {
                if let Some(&idx) = regex_slots.get(regex.key.as_str()) {
                    regex_entries[idx].1.push(slot_idx);
                } else {
                    let idx = regex_entries.len();
                    regex_slots.insert(regex.key.as_str(), idx);
                    regex_entries.push((regex, vec![slot_idx]));
                }
            }
            CatalogRule::UserSignature(sig) => {
                if let Some(&idx) = sig_slots.get(sig.key.as_str()) {
                    sig_entries[idx].1.push(slot_idx);
                } else {
                    let idx = sig_entries.len();
                    sig_slots.insert(sig.key.as_str(), idx);
                    sig_entries.push((sig, vec![slot_idx]));
                }
            }
            CatalogRule::UserDictionary(dict) => {
                if let Some(&idx) = dict_slots.get(dict.key.as_str()) {
                    dict_entries[idx].1.push(slot_idx);
                } else {
                    let idx = dict_entries.len();
                    dict_slots.insert(dict.key.as_str(), idx);
                    dict_entries.push((dict, vec![slot_idx]));
                }
            }
        }
    }

    let empty_dicts = InMemoryDictionaryProvider::new();
    let synthetic_regex_detectors: Vec<Detector> = regex_entries
        .iter()
        .map(|&(regex, _)| regex.to_synthetic_detector())
        .collect();
    let mut rule_inputs: Vec<RuleInput<'_>> =
        Vec::with_capacity(det_entries.len() + synthetic_regex_detectors.len());
    for &(detector, dictionaries, _) in &det_entries {
        rule_inputs.push(RuleInput {
            detector,
            dictionaries: dictionaries.unwrap_or(&empty_dicts),
        });
    }
    for detector in &synthetic_regex_detectors {
        rule_inputs.push(RuleInput {
            detector,
            dictionaries: &empty_dicts,
        });
    }
    let sig_inputs: Vec<UserSignatureInput<'_>> = sig_entries
        .iter()
        .map(|&(sig, _)| UserSignatureInput {
            literal: &sig.literal,
            boundary_mode: sig.boundary_mode,
            case_insensitive: sig.case_insensitive,
        })
        .collect();
    let dict_inputs: Vec<UserDictionaryInput<'_>> = dict_entries
        .iter()
        .map(|&(dict, _)| UserDictionaryInput {
            entries: dict.entries(),
            boundary_mode: dict.boundary_mode,
            case_insensitive: dict.case_insensitive,
        })
        .collect();

    let mut rule_to_target_slots = Vec::with_capacity(
        det_entries.len() + regex_entries.len() + sig_entries.len() + dict_entries.len(),
    );
    for (_, _, slots) in det_entries {
        rule_to_target_slots.push(slots);
    }
    for (_, slots) in regex_entries {
        rule_to_target_slots.push(slots);
    }
    for (_, slots) in sig_entries {
        rule_to_target_slots.push(slots);
    }
    for (_, slots) in dict_entries {
        rule_to_target_slots.push(slots);
    }

    let program = EngineProgram::compile_with_dictionaries(&rule_inputs, &sig_inputs, &dict_inputs)
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;

    Ok(CompiledTextMatcher {
        program,
        rule_to_target_slots,
        _phantom: std::marker::PhantomData,
    })
}

pub(crate) struct PreparedTextMatcher<'a> {
    matcher: CompiledTextMatcher<'a>,
    scratch: EngineScratch,
    targets: Vec<&'a PreparedTarget<'a>>,
}

impl<'a> PreparedTextMatcher<'a> {
    pub(crate) fn new(targets: &[&'a PreparedTarget<'a>]) -> RewriteResult<Self> {
        let matcher = compile_text_matcher(targets)?;
        let scratch = EngineScratch::new(&matcher.program, DEFAULT_SCRATCH_MAX_BYTES)
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        Ok(Self {
            matcher,
            scratch,
            targets: targets.to_vec(),
        })
    }

    pub(crate) fn targets(&self) -> &[&'a PreparedTarget<'a>] {
        &self.targets
    }

    pub(crate) fn find_all_verified_matches(
        &mut self,
        text: &str,
        is_cell: bool,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> RewriteResult<(Vec<VerifiedTextMatch>, bool)> {
        let (mut raw, saw_unverified) =
            self.scan_verified_candidates(text, is_cell, custom_validator)?;
        raw.sort_by(|a, b| {
            let la = a.end.saturating_sub(a.start);
            let lb = b.end.saturating_sub(b.start);
            lb.cmp(&la)
                .then_with(|| a.start.cmp(&b.start))
                .then_with(|| a.target_index.cmp(&b.target_index))
        });

        let mut accepted: Vec<VerifiedTextMatch> = Vec::new();
        for cand in raw {
            if !accepted
                .iter()
                .any(|ex| spans_overlap(cand.start, cand.end, ex.start, ex.end))
            {
                accepted.push(cand);
            }
        }
        accepted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
        Ok((accepted, saw_unverified))
    }

    fn scan_verified_candidates(
        &mut self,
        text: &str,
        is_cell: bool,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> RewriteResult<(Vec<VerifiedTextMatch>, bool)> {
        if text.is_empty() || self.targets.is_empty() {
            return Ok((Vec::new(), false));
        }

        let ctx = ScanWindowContext {
            text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell,
        };
        let candidates = self
            .matcher
            .program
            .scan_window(&mut self.scratch, &ctx)
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;

        let mut found = Vec::new();
        let mut saw_unverified_plugin = false;

        for &cand in candidates {
            let Some(slots) = self.matcher.rule_to_target_slots.get(cand.rule_index) else {
                continue;
            };
            for &slot_idx in slots {
                let target = self.targets[slot_idx];
                match verify_utf8_span_for_mask(
                    text,
                    cand.start..cand.end,
                    true,
                    true,
                    target,
                    custom_validator,
                ) {
                    Ok(live_value) => {
                        let masked_value = apply_mask_for_detector(
                            &live_value,
                            &target.mask_config,
                            target.detector_key(),
                        );
                        found.push(VerifiedTextMatch {
                            start: cand.start,
                            end: cand.end,
                            masked_value,
                            target_index: slot_idx,
                        });
                    }
                    Err(err) if matches!(*err, MaskOutcome::AbortedUnverifiedPlugin) => {
                        saw_unverified_plugin = true;
                    }
                    Err(err) if matches!(*err, MaskOutcome::AbortedSourceModified) => {}
                    Err(other) => return Err(other),
                }
            }
        }

        Ok((found, saw_unverified_plugin))
    }
}

fn spans_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    if a_start == a_end && b_start == b_end {
        a_start == b_start
    } else {
        a_start < b_end && b_start < a_end
    }
}

/// Finds all non-overlapping verified matches of `targets` in `text` (for opportunistic scans
/// such as `pivotCache`, `<w:delText>`, `<mc:Fallback>`, comments, and revisions).
pub(crate) fn find_all_verified_matches_in_text(
    text: &str,
    is_cell: bool,
    targets: &[&PreparedTarget<'_>],
    custom_validator: Option<&dyn CustomValidator>,
) -> RewriteResult<(Vec<VerifiedTextMatch>, bool)> {
    if text.is_empty() || targets.is_empty() {
        return Ok((Vec::new(), false));
    }
    if targets.iter().any(|t| t.is_external_analyzer()) {
        return abort_rewrite(MaskOutcome::AbortedUnverifiable);
    }
    let mut prepared = PreparedTextMatcher::new(targets)?;
    prepared.find_all_verified_matches(text, is_cell, custom_validator)
}

/// Assigns every explicit target in `targets` to a distinct non-overlapping verified occurrence in
/// `text`, returning `AbortedSourceModified`, `AbortedUnverifiedPlugin`, `AbortedUnverifiable`, or
/// `AbortedOverlappingLocators` if any target cannot be satisfied.
pub(crate) fn assign_explicit_targets_in_text(
    text: &str,
    is_cell: bool,
    targets: &[&PreparedTarget<'_>],
    custom_validator: Option<&dyn CustomValidator>,
) -> RewriteResult<Vec<VerifiedTextMatch>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut assigned: Vec<VerifiedTextMatch> = Vec::with_capacity(targets.len());
    let mut regex_indices: Vec<usize> = Vec::new();
    let mut regex_targets: Vec<&PreparedTarget<'_>> = Vec::new();

    for (orig_idx, &target) in targets.iter().enumerate() {
        if target.is_external_analyzer() {
            let Some((us, ue)) = target.utf8_span else {
                return abort_rewrite(MaskOutcome::AbortedUnverifiable);
            };
            let (Ok(s), Ok(e)) = (usize::try_from(us), usize::try_from(ue)) else {
                return abort_rewrite(MaskOutcome::AbortedUnverifiable);
            };
            let live_value =
                verify_utf8_span_for_mask(text, s..e, true, true, target, custom_validator)?;
            if assigned
                .iter()
                .any(|ex| spans_overlap(s, e, ex.start, ex.end))
            {
                return abort_rewrite(MaskOutcome::AbortedOverlappingLocators);
            }
            let masked_value =
                apply_mask_for_detector(&live_value, &target.mask_config, target.detector_key());
            assigned.push(VerifiedTextMatch {
                start: s,
                end: e,
                masked_value,
                target_index: orig_idx,
            });
        } else {
            regex_indices.push(orig_idx);
            regex_targets.push(target);
        }
    }

    if !regex_targets.is_empty() {
        let mut prepared = PreparedTextMatcher::new(&regex_targets)?;
        let (candidates, saw_unverified) =
            prepared.scan_verified_candidates(text, is_cell, custom_validator)?;

        let mut per_target: Vec<Vec<VerifiedTextMatch>> = vec![Vec::new(); regex_targets.len()];
        for mut m in candidates {
            let local_idx = m.target_index;
            m.target_index = regex_indices[local_idx];
            per_target[local_idx].push(m);
        }
        for list in &mut per_target {
            list.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
        }

        if per_target.iter().any(Vec::is_empty) {
            return abort_rewrite(if saw_unverified {
                MaskOutcome::AbortedUnverifiedPlugin
            } else {
                MaskOutcome::AbortedSourceModified
            });
        }

        // Assign targets with the fewest candidate occurrences first (MRV).
        let mut order: Vec<usize> = (0..regex_targets.len()).collect();
        order.sort_by_key(|&idx| per_target[idx].len());

        for t_idx in order {
            let mut chosen: Option<VerifiedTextMatch> = None;
            for cand in &per_target[t_idx] {
                if !assigned
                    .iter()
                    .any(|ex| spans_overlap(cand.start, cand.end, ex.start, ex.end))
                {
                    chosen = Some(cand.clone());
                    break;
                }
            }
            let Some(m) = chosen else {
                // Distinguish identical-only single occurrence (missing occurrence) from partial overlap.
                let only_exact_same = per_target[t_idx].len() == 1
                    && assigned.iter().any(|ex| {
                        ex.start == per_target[t_idx][0].start && ex.end == per_target[t_idx][0].end
                    });
                return abort_rewrite(if only_exact_same {
                    MaskOutcome::AbortedSourceModified
                } else {
                    MaskOutcome::AbortedOverlappingLocators
                });
            };
            assigned.push(m);
        }
    }

    assigned.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    Ok(assigned)
}

pub(crate) fn apply_text_edits(text: &str, edits: &[VerifiedTextMatch]) -> Zeroizing<String> {
    if edits.is_empty() {
        return Zeroizing::new(text.to_owned());
    }
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    let mut cursor = 0usize;
    for edit in edits {
        if edit.start > cursor {
            out.push_str(&text[cursor..edit.start]);
        }
        out.push_str(&edit.masked_value);
        cursor = edit.end;
    }
    if cursor < text.len() {
        out.push_str(&text[cursor..]);
    }
    out
}

pub(crate) fn dedup_targets<'a>(prepared: &'a [PreparedTarget<'a>]) -> Vec<&'a PreparedTarget<'a>> {
    let refs: Vec<&'a PreparedTarget<'a>> = prepared.iter().collect();
    dedup_target_refs(&refs)
}

pub(crate) fn dedup_target_refs<'a>(
    list: &[&'a PreparedTarget<'a>],
) -> Vec<&'a PreparedTarget<'a>> {
    let mut out: Vec<&'a PreparedTarget<'a>> = Vec::with_capacity(list.len());
    for &t in list {
        let exists = out.iter().any(|u| {
            u.expected_value_hmac == t.expected_value_hmac
                && u.master_key.key_id() == t.master_key.key_id()
        });
        if !exists {
            out.push(t);
        }
    }
    out
}

pub(crate) fn apply_local_string_edits(orig: &str, edits: &mut [(usize, usize, String)]) -> String {
    edits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut out = String::with_capacity(orig.len());
    let mut cursor = 0usize;
    for (s, e, rep) in edits.iter() {
        if *s > cursor {
            out.push_str(&orig[cursor..*s]);
        }
        out.push_str(rep);
        cursor = *e;
    }
    if cursor < orig.len() {
        out.push_str(&orig[cursor..]);
    }
    out
}
