//! Pure privacy-preserving windowing and multi-finding sanitization for `ContextStorePolicy`.

use std::borrow::Cow;

use ads_detect::{DetectionPlan, Finding};
use ads_extract::OwnedRecordField;
use ads_mask::{MaskConfig, mask_preview};
use ads_types::DetectorId;

use super::config::MAX_STORED_CONTEXT_BYTES;

const SPAN_INDEX_BLOCK_SIZE: usize = 32;

/// Byte span of a detected finding inside a scanned UTF-8 buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContextSpan {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) detector_id: DetectorId,
}

/// Spatial index over [`ContextSpan`]s enabling `O(log N + K)` overlap queries on dense inputs.
#[derive(Debug, Clone, Default)]
pub(crate) struct ContextSpanIndex {
    spans: Vec<ContextSpan>,
    block_max_tree: Vec<usize>,
    num_blocks: usize,
}

impl ContextSpanIndex {
    #[must_use]
    pub(crate) fn new(mut spans: Vec<ContextSpan>) -> Self {
        spans.retain(|s| s.start < s.end);
        spans.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));

        if spans.len() <= SPAN_INDEX_BLOCK_SIZE * 2 {
            return Self {
                spans,
                block_max_tree: Vec::new(),
                num_blocks: 0,
            };
        }

        let num_blocks = spans.len().div_ceil(SPAN_INDEX_BLOCK_SIZE);
        let cap = num_blocks.next_power_of_two();
        let mut block_max_tree = vec![0usize; cap * 2];

        for b in 0..num_blocks {
            let s_start = b * SPAN_INDEX_BLOCK_SIZE;
            let s_end = (s_start + SPAN_INDEX_BLOCK_SIZE).min(spans.len());
            block_max_tree[cap + b] = spans[s_start..s_end]
                .iter()
                .map(|s| s.end)
                .max()
                .unwrap_or(0);
        }
        for i in (1..cap).rev() {
            block_max_tree[i] = block_max_tree[2 * i].max(block_max_tree[2 * i + 1]);
        }

        Self {
            spans,
            block_max_tree,
            num_blocks,
        }
    }

    fn visit_overlapping(
        &self,
        win_start: usize,
        win_end: usize,
        mut on_overlap: impl FnMut(ContextSpan),
    ) {
        if win_start >= win_end || self.spans.is_empty() {
            return;
        }
        let end_limit = self.spans.partition_point(|s| s.start < win_end);
        if end_limit == 0 {
            return;
        }

        if self.num_blocks == 0 {
            for &span in &self.spans[..end_limit] {
                if span.end > win_start {
                    on_overlap(span);
                }
            }
            return;
        }

        let max_block = (end_limit - 1) / SPAN_INDEX_BLOCK_SIZE;
        let cap = self.block_max_tree.len() / 2;
        self.visit_tree(
            1,
            0,
            cap - 1,
            end_limit,
            max_block,
            win_start,
            win_end,
            &mut on_overlap,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_tree(
        &self,
        node: usize,
        node_l: usize,
        node_r: usize,
        end_limit: usize,
        max_block: usize,
        win_start: usize,
        win_end: usize,
        on_overlap: &mut impl FnMut(ContextSpan),
    ) {
        if node_l > max_block
            || node_l >= self.num_blocks
            || self.block_max_tree[node] <= win_start
        {
            return;
        }
        let first_span_idx = node_l * SPAN_INDEX_BLOCK_SIZE;
        if self.spans[first_span_idx].start >= win_end {
            return;
        }
        if node_l == node_r {
            let s_end = (first_span_idx + SPAN_INDEX_BLOCK_SIZE).min(end_limit);
            for &span in &self.spans[first_span_idx..s_end] {
                if span.end > win_start {
                    on_overlap(span);
                }
            }
            return;
        }
        let mid = node_l + (node_r - node_l) / 2;
        self.visit_tree(
            node * 2,
            node_l,
            mid,
            end_limit,
            max_block,
            win_start,
            win_end,
            on_overlap,
        );
        self.visit_tree(
            node * 2 + 1,
            mid + 1,
            node_r,
            end_limit,
            max_block,
            win_start,
            win_end,
            on_overlap,
        );
    }
}

/// Resolves the active [`MaskConfig`] for `detector_id` (pack detector -> user signature -> default).
#[must_use]
pub(crate) fn mask_config_for_detector(
    plan: &DetectionPlan,
    detector_id: DetectorId,
) -> Cow<'_, MaskConfig> {
    if let Some(resolved) = plan.detector(detector_id) {
        Cow::Borrowed(&resolved.detector.mask_default)
    } else if let Some(sig) = plan.user_signature(detector_id) {
        Cow::Borrowed(&sig.mask_default)
    } else {
        Cow::Owned(MaskConfig::default())
    }
}

#[inline]
fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[inline]
fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Computes the UTF-8 byte bounds `[win_start, win_end)` covering `±radius_chars`
/// Unicode scalar values around `[target_start, target_end)` (bounded by `MAX_STORED_CONTEXT_BYTES`).
#[must_use]
pub(crate) fn compute_char_window(
    text: &str,
    target_start: usize,
    target_end: usize,
    radius_chars: usize,
) -> (usize, usize) {
    let t_start = floor_char_boundary(text, target_start);
    let t_end = ceil_char_boundary(text, target_end).max(t_start);

    // Since each UTF-8 character in the final output takes >= 1 byte, keeping more than
    // MAX_STORED_CONTEXT_BYTES chars on either side can never survive final truncation.
    let bounded_radius = radius_chars.min(MAX_STORED_CONTEXT_BYTES);

    let win_start = if bounded_radius == 0 {
        t_start
    } else {
        text[..t_start]
            .char_indices()
            .rev()
            .nth(bounded_radius - 1)
            .map_or(0, |(idx, _)| idx)
    };

    let win_end = if bounded_radius == 0 {
        t_end
    } else {
        text[t_end..]
            .char_indices()
            .nth(bounded_radius)
            .map_or(text.len(), |(idx, _)| t_end + idx)
    };

    (win_start, win_end)
}

#[allow(clippy::too_many_arguments)]
fn apply_span_mask(
    text: &str,
    win_start: usize,
    win_end: usize,
    span_start: usize,
    span_end: usize,
    detector_id: DetectorId,
    plan: &DetectionPlan,
    char_byte_starts: &[usize],
    out_chars: &mut [char],
    is_masked: &mut [bool],
) {
    let s = floor_char_boundary(text, span_start);
    let e = ceil_char_boundary(text, span_end);
    if s >= e || s >= win_end || e <= win_start {
        return;
    }

    let mask_cfg = mask_config_for_detector(plan, detector_id);
    let full_raw = &text[s..e];
    let full_masked = mask_preview(full_raw, mask_cfg.as_ref());

    if full_raw.chars().count() == full_masked.as_str().chars().count() {
        for ((rel_b, raw_ch), m_ch) in full_raw.char_indices().zip(full_masked.as_str().chars()) {
            let abs_b = s + rel_b;
            if abs_b >= win_start
                && abs_b < win_end
                && let Ok(idx) = char_byte_starts.binary_search(&abs_b)
                && !is_masked[idx]
            {
                out_chars[idx] = m_ch;
                if m_ch != raw_ch {
                    is_masked[idx] = true;
                }
            }
        }
    } else {
        let start_idx = char_byte_starts.partition_point(|&b| b < s);
        let end_idx = char_byte_starts.partition_point(|&b| b < e);
        for idx in start_idx..end_idx {
            out_chars[idx] = mask_cfg.mask_char;
            is_masked[idx] = true;
        }
    }
}

fn truncate_masked_chars_to_budget(
    masked_chars: &[char],
    target_char_start: usize,
    target_char_end: usize,
    max_bytes: usize,
) -> String {
    let total_bytes: usize = masked_chars.iter().map(|c| c.len_utf8()).sum();
    if total_bytes <= max_bytes {
        return masked_chars.iter().collect();
    }

    let target_slice = &masked_chars[target_char_start..target_char_end];
    let target_bytes: usize = target_slice.iter().map(|c| c.len_utf8()).sum();

    if target_bytes > max_bytes {
        let mut out = String::with_capacity(max_bytes);
        let mut used = 0usize;
        for &ch in target_slice {
            let w = ch.len_utf8();
            if used + w > max_bytes {
                break;
            }
            out.push(ch);
            used += w;
        }
        return out;
    }

    let surrounding_budget = max_bytes - target_bytes;
    let right_total_bytes: usize = masked_chars[target_char_end..]
        .iter()
        .map(|c| c.len_utf8())
        .sum();
    let left_alloc = (surrounding_budget / 2).max(surrounding_budget.saturating_sub(right_total_bytes));

    let mut start_idx = target_char_start;
    let mut left_bytes = 0usize;
    while start_idx > 0 {
        let w = masked_chars[start_idx - 1].len_utf8();
        if left_bytes + w > left_alloc {
            break;
        }
        start_idx -= 1;
        left_bytes += w;
    }

    let right_alloc = surrounding_budget.saturating_sub(left_bytes);
    let mut end_idx = target_char_end;
    let mut right_bytes = 0usize;
    while end_idx < masked_chars.len() {
        let w = masked_chars[end_idx].len_utf8();
        if right_bytes + w > right_alloc {
            break;
        }
        end_idx += 1;
        right_bytes += w;
    }

    masked_chars[start_idx..end_idx].iter().collect()
}

fn build_sanitized_context_inner(
    text: &str,
    target_start: usize,
    target_end: usize,
    target_detector_id: DetectorId,
    radius_chars: usize,
    plan: &DetectionPlan,
    visit_spans: impl FnOnce(usize, usize, &mut dyn FnMut(ContextSpan)),
) -> String {
    let t_start = floor_char_boundary(text, target_start);
    let t_end = ceil_char_boundary(text, target_end).max(t_start);
    let (win_start, win_end) = compute_char_window(text, t_start, t_end, radius_chars);

    let window_str = &text[win_start..win_end];
    let mut char_byte_starts = Vec::new();
    let mut out_chars = Vec::new();
    for (rel_idx, ch) in window_str.char_indices() {
        char_byte_starts.push(win_start + rel_idx);
        out_chars.push(ch);
    }
    let mut is_masked = vec![false; out_chars.len()];

    // Mask the target finding first so its MaskConfig takes precedence at identical positions.
    apply_span_mask(
        text,
        win_start,
        win_end,
        t_start,
        t_end,
        target_detector_id,
        plan,
        &char_byte_starts,
        &mut out_chars,
        &mut is_masked,
    );

    // Mask every overlapping or clipped finding in the window.
    let mut mask_neighbor = |span: ContextSpan| {
        apply_span_mask(
            text,
            win_start,
            win_end,
            span.start,
            span.end,
            span.detector_id,
            plan,
            &char_byte_starts,
            &mut out_chars,
            &mut is_masked,
        );
    };
    visit_spans(win_start, win_end, &mut mask_neighbor);

    let target_char_start = char_byte_starts.partition_point(|&b| b < t_start);
    let target_char_end = char_byte_starts.partition_point(|&b| b < t_end);
    truncate_masked_chars_to_budget(
        &out_chars,
        target_char_start,
        target_char_end,
        MAX_STORED_CONTEXT_BYTES,
    )
}

/// Builds a sanitized context snippet (`<= MAX_STORED_CONTEXT_BYTES` valid UTF-8) around
/// `[target_start, target_end)` in `text`, masking the target and all findings in `spans` that
/// overlap the `±radius_chars` window.
#[must_use]
pub(crate) fn build_sanitized_context(
    text: &str,
    target_start: usize,
    target_end: usize,
    target_detector_id: DetectorId,
    spans: &[ContextSpan],
    radius_chars: usize,
    plan: &DetectionPlan,
) -> String {
    build_sanitized_context_inner(
        text,
        target_start,
        target_end,
        target_detector_id,
        radius_chars,
        plan,
        |win_start, win_end, on_overlap| {
            for &span in spans {
                if span.start < win_end && span.end > win_start {
                    on_overlap(span);
                }
            }
        },
    )
}

/// Indexed variant of [`build_sanitized_context`] avoiding quadratic scans on dense inputs.
#[must_use]
pub(crate) fn build_sanitized_context_with_index(
    text: &str,
    target_start: usize,
    target_end: usize,
    target_detector_id: DetectorId,
    index: &ContextSpanIndex,
    radius_chars: usize,
    plan: &DetectionPlan,
) -> String {
    build_sanitized_context_inner(
        text,
        target_start,
        target_end,
        target_detector_id,
        radius_chars,
        plan,
        |win_start, win_end, on_overlap| {
            index.visit_overlapping(win_start, win_end, on_overlap);
        },
    )
}

/// Pre-joined row/batch buffer mapping multi-field [`Finding`] offsets into a single context string.
pub(crate) struct FieldsContextBuffer {
    joined: String,
    field_offsets: Vec<usize>,
    span_index: ContextSpanIndex,
}

impl FieldsContextBuffer {
    #[must_use]
    pub(crate) fn new(fields: &[OwnedRecordField], findings: &[Finding]) -> Self {
        let total_len = fields
            .iter()
            .map(|f| f.value.len())
            .sum::<usize>()
            .saturating_add(fields.len().saturating_sub(1));
        let mut joined = String::with_capacity(total_len);
        let mut field_offsets = Vec::with_capacity(fields.len());
        for (idx, field) in fields.iter().enumerate() {
            if idx > 0 {
                joined.push(',');
            }
            field_offsets.push(joined.len());
            joined.push_str(&field.value);
        }

        let spans: Vec<ContextSpan> = findings
            .iter()
            .filter_map(|f| {
                let f_idx = usize::try_from(f.field_index.unwrap_or(0)).ok()?;
                let base = *field_offsets.get(f_idx)?;
                let field = fields.get(f_idx)?;
                if f.start <= f.end && f.end <= field.value.len() {
                    Some(ContextSpan {
                        start: base + f.start,
                        end: base + f.end,
                        detector_id: f.detector_id,
                    })
                } else {
                    None
                }
            })
            .collect();

        Self {
            joined,
            field_offsets,
            span_index: ContextSpanIndex::new(spans),
        }
    }

    #[must_use]
    pub(crate) fn sanitize_for_finding(
        &self,
        finding: &Finding,
        field_idx: usize,
        radius_chars: usize,
        plan: &DetectionPlan,
    ) -> String {
        let Some(&base) = self.field_offsets.get(field_idx) else {
            return String::new();
        };
        build_sanitized_context_with_index(
            &self.joined,
            base.saturating_add(finding.start),
            base.saturating_add(finding.end),
            finding.detector_id,
            &self.span_index,
            radius_chars,
            plan,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::sync::Arc;

    use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
    use ads_mask::{MaskConfig, MaskStrategy};
    use ads_pack::{
        ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig,
        TrustStore, compute_pack_key_id,
    };
    use ads_pattern::{BoundaryRule, BoundarySpec};
    use ads_types::{Normalizer, Severity};
    use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
    use ciborium::cbor;
    use ed25519_dalek::{Signer, SigningKey};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;

    fn build_unit_plan() -> Arc<DetectionPlan> {
        let sk = SigningKey::from_bytes(&[12u8; 32]);
        let scoring = ScoringConfig {
            prior: -2.0,
            report_threshold: 0.5,
            pattern_llr: 5.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
        };
        let make_det = |key: &str, mask: MaskConfig| {
            cbor!({
                "key" => key,
                "version" => "1.0.0",
                "severity" => "high",
                "category" => "pii",
                "jurisdiction" => "global",
                "pattern" => "DUMMY",
                "capabilities_required" => [],
                "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::None)).unwrap(),
                "normalizer" => ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
                "normalizer_version" => 1u64,
                "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
                "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
                "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
                "mask_default" => ciborium::Value::serialized(&mask).unwrap()
            })
            .unwrap()
        };

        let dets = [
            make_det("det.redact", MaskConfig::redact('*')),
            make_det("det.keep_first_4", MaskConfig::keep_first(4, '*')),
            make_det("det.keep_last_4", MaskConfig::keep_last(4, '*')),
            make_det(
                "det.card",
                MaskConfig {
                    strategy: MaskStrategy::PreserveFormat,
                    keep_first: 4,
                    keep_last: 4,
                    mask_char: '*',
                },
            ),
        ];

        let dicts = InMemoryDictionaryProvider::new();
        let payload = cbor!({
            "pack_id" => "ads.test.context.unit",
            "pack_version" => "1.0.0",
            "min_engine_abi" => 1u64,
            "detectors" => dets,
            "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
        })
        .unwrap();
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

        let vk = sk.verifying_key();
        let key_id = compute_pack_key_id(vk.as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        let mut sign_input = Vec::with_capacity(header.len() + compressed.len());
        sign_input.extend_from_slice(&header);
        sign_input.extend_from_slice(&compressed);
        let sig = sk.sign(&sign_input);
        let mut pack_bytes = Vec::with_capacity(sign_input.len() + 64);
        pack_bytes.extend_from_slice(&header);
        pack_bytes.extend_from_slice(&sig.to_bytes());
        pack_bytes.extend_from_slice(&compressed);

        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap());
        let opts = PlanOptions {
            user_signatures: vec![UserSignature {
                key: String::from("user.sig"),
                literal: String::from("SECRET"),
                severity: Severity::Critical,
                boundary_mode: UserSigBoundary::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('#'),
            }],
            ..PlanOptions::default()
        };
        Arc::new(
            DetectionPlan::from_sources_with_options(
                vec![(PackSourceKind::Builtin, pack)],
                &BTreeSet::new(),
                &opts,
            )
            .unwrap(),
        )
    }

    #[test]
    fn masks_left_and_right_clipped_neighbors_using_full_finding_masks() {
        let plan = build_unit_plan();
        let det_first = plan.find_detector("det.keep_first_4").unwrap();
        let det_last = plan.find_detector("det.keep_last_4").unwrap();
        let det_redact = plan.find_detector("det.redact").unwrap();

        // Left neighbor [0..12) "ABCD12345678" with KeepFirst(4) -> "ABCD********".
        // Window starts 4 chars before target -> cuts off at "5678", so visible part MUST be "****" (not "5678"!).
        // Right neighbor [24..36) "11112222WXYZ" with KeepLast(4) -> "********WXYZ".
        // Window ends 4 chars after target -> cuts off at "1111", so visible part MUST be "****" (not "1111"!).
        let text = "ABCD12345678__TARGET__11112222WXYZ";
        let target_start = text.find("TARGET").unwrap();
        let target_end = target_start + "TARGET".len();

        let spans = vec![
            ContextSpan {
                start: 0,
                end: 12,
                detector_id: det_first,
            },
            ContextSpan {
                start: target_start,
                end: target_end,
                detector_id: det_redact,
            },
            ContextSpan {
                start: 22,
                end: 34,
                detector_id: det_last,
            },
        ];

        let out = build_sanitized_context(
            text,
            target_start,
            target_end,
            det_redact,
            &spans,
            6,
            &plan,
        );
        assert_eq!(out, "****__******__****");
    }

    #[test]
    fn overlapping_and_nested_spans_never_unmask_or_panic() {
        let plan = build_unit_plan();
        let d_kf = plan.find_detector("det.keep_first_4").unwrap();
        let d_red = plan.find_detector("det.redact").unwrap();
        let d_sig = plan.find_detector("user.sig").unwrap();

        let text = "xxABCDEFGHyy";
        let spans = vec![
            // Nested redact inside keep_first_4's kept prefix
            ContextSpan {
                start: 2,
                end: 6,
                detector_id: d_red,
            },
            ContextSpan {
                start: 2,
                end: 10,
                detector_id: d_kf,
            },
            ContextSpan {
                start: 4,
                end: 8,
                detector_id: d_sig,
            },
        ];

        let out = build_sanitized_context(text, 2, 10, d_kf, &spans, 10, &plan);
        assert_eq!(out, "xx********yy");
        assert!(!out.contains("ABCD"));
        assert!(!out.contains("EFGH"));
    }

    #[test]
    fn clamps_large_cyrillic_and_emoji_window_to_256_bytes_preserving_target() {
        let plan = build_unit_plan();
        let d_red = plan.find_detector("det.redact").unwrap();

        let left = "Я🚀".repeat(200);
        let right = "Ю🔒".repeat(200);
        let text = format!("{left}4276-3800-1234-5679{right}");
        let t_start = left.len();
        let t_end = t_start + "4276-3800-1234-5679".len();

        let out = build_sanitized_context(
            &text,
            t_start,
            t_end,
            d_red,
            &[ContextSpan {
                start: t_start,
                end: t_end,
                detector_id: d_red,
            }],
            500,
            &plan,
        );

        assert!(out.len() <= MAX_STORED_CONTEXT_BYTES);
        assert!(out.contains("*******************"));
        assert!(!out.contains("4276-3800-1234-5679"));
    }

    #[test]
    fn oversized_target_is_masked_before_truncation_to_256_bytes() {
        let plan = build_unit_plan();
        let d_red = plan.find_detector("det.redact").unwrap();

        let secret = "Ж".repeat(200); // 400 UTF-8 bytes, 200 chars
        let text = format!("prefix {secret} suffix");
        let t_start = "prefix ".len();
        let t_end = t_start + secret.len();

        let out = build_sanitized_context(&text, t_start, t_end, d_red, &[], 16, &plan);
        assert!(out.len() <= MAX_STORED_CONTEXT_BYTES);
        assert!(!out.contains('Ж'));
    }

    #[test]
    fn span_index_handles_dense_spans_and_giant_adversarial_span() {
        let plan = build_unit_plan();
        let d_red = plan.find_detector("det.redact").unwrap();
        let d_sig = plan.find_detector("user.sig").unwrap();

        // Build 300 disjoint spans plus one giant span covering the whole buffer.
        let mut text = String::new();
        let mut spans = vec![ContextSpan {
            start: 0,
            end: 0, // updated below
            detector_id: d_sig,
        }];
        for i in 0..300usize {
            let s = text.len();
            text.push_str("SECRET_");
            let e = text.len();
            spans.push(ContextSpan {
                start: s,
                end: e,
                detector_id: d_red,
            });
            let _ = write!(text, "{i:03} ");
        }
        // Giant span at start covering [0..text.len() / 2)
        spans[0].end = text.len() / 2;

        let index = ContextSpanIndex::new(spans.clone());
        for probe_idx in [1usize, 50, 150, 299] {
            let target = spans[probe_idx];
            let linear = build_sanitized_context(
                &text,
                target.start,
                target.end,
                target.detector_id,
                &spans,
                24,
                &plan,
            );
            let indexed = build_sanitized_context_with_index(
                &text,
                target.start,
                target.end,
                target.detector_id,
                &index,
                24,
                &plan,
            );
            assert_eq!(indexed, linear);
            assert!(!indexed.contains("SECRET"));
        }
    }
}
