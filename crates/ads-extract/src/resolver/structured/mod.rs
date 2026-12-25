//! Format-aware read-only resolvers for structured text formats (`JSONL`, `JSON`, `YAML`,
//! `XML`, and `HTML`).

mod html;
mod json;
mod xml;
mod yaml;

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus,
};
use zeroize::Zeroizing;

use super::verify_util::{
    CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window, head_chars,
    search_and_verify_in_text, verify_leaf_text_with_optional_range,
};

pub(crate) use html::{resolve_html_file_range_from_source, resolve_html_structured_from_source};
pub(crate) use json::{resolve_json_from_source, resolve_jsonl_from_source};
pub(crate) use xml::resolve_xml_from_source;
pub(crate) use yaml::resolve_yaml_from_source;

pub(super) const MAX_STRUCTURED_LINE_BYTES: u64 = 16 * 1024 * 1024;

pub(super) fn last_member_from_json_path(path: &str) -> Option<String> {
    if let Some(dot) = path.rfind('.') {
        let candidate = &path[dot + 1..];
        let name = candidate.split('[').next().unwrap_or(candidate);
        if !name.is_empty() {
            return Some(name.to_owned());
        }
    }
    None
}

pub(super) struct BestCandidate {
    pub(super) matched_value: Zeroizing<String>,
    pub(super) status: SpanVerifyStatus,
    pub(super) context_window: Zeroizing<String>,
    pub(super) match_range_in_window: std::ops::Range<usize>,
    pub(super) leaf_window_byte_offset: u64,
}

impl BestCandidate {
    pub(super) const fn rank(status: SpanVerifyStatus) -> u8 {
        match status {
            SpanVerifyStatus::Verified => 5,
            SpanVerifyStatus::UnverifiedPluginError => 4,
            SpanVerifyStatus::Unverifiable => 3,
            SpanVerifyStatus::ValueChanged => 2,
            SpanVerifyStatus::BoundaryBroken => 1,
            SpanVerifyStatus::NotAMatch => 0,
        }
    }

    pub(super) fn update_from_text(
        &mut self,
        text: &str,
        is_cell: bool,
        req: &ResolveLocatorRequest<'_>,
        rule: CatalogRule<'_>,
        master_key: &LedgerMasterKey,
    ) -> Result<bool, Box<ResolveOutcome>> {
        let (_, utf8_span) = ads_reveal::strip_trailing_utf8_span(&req.locator.segments);
        if utf8_span.is_some()
            || ads_reveal::is_external_analyzer_locator(req.finding_flags, req.locator)
        {
            match verify_leaf_text_with_optional_range(
                text,
                utf8_span,
                is_cell,
                req,
                rule,
                master_key,
                ResolvedContextMeta::default(),
            ) {
                ResolveOutcome::Resolved(span) => {
                    if Self::rank(span.status) > Self::rank(self.status)
                        || (Self::rank(span.status) == Self::rank(self.status)
                            && self.context_window.is_empty()
                            && !span.context_window.is_empty())
                    {
                        self.matched_value = span.matched_value;
                        self.status = span.status;
                        self.context_window = span.context_window;
                        self.match_range_in_window = span.match_range_in_window;
                        self.leaf_window_byte_offset = span.leaf_window_byte_offset;
                    }
                    return Ok(matches!(
                        self.status,
                        SpanVerifyStatus::Verified | SpanVerifyStatus::UnverifiedPluginError
                    ));
                }
                other => return Err(Box::new(other)),
            }
        }

        let (span, matched, status) = search_and_verify_in_text(
            text,
            is_cell,
            rule,
            req.custom_validator,
            master_key,
            req.expected_value_hmac,
        )?;
        let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
        let (win, range, leaf_off) = if span.start < span.end || !matched.is_empty() {
            let (win, range) = build_context_window(text, span.clone(), radius);
            let off = u64::try_from(span.start.saturating_sub(range.start)).unwrap_or(0);
            (win, range, off)
        } else {
            let truncated = head_chars(text, radius.saturating_mul(2).max(128));
            (Zeroizing::new(String::from(truncated)), 0..0, 0)
        };
        if Self::rank(status) > Self::rank(self.status) || self.context_window.is_empty() {
            self.matched_value = matched;
            self.status = status;
            self.context_window = win;
            self.match_range_in_window = range;
            self.leaf_window_byte_offset = leaf_off;
        }
        Ok(matches!(
            status,
            SpanVerifyStatus::Verified | SpanVerifyStatus::UnverifiedPluginError
        ))
    }

    pub(super) fn empty() -> Self {
        Self {
            matched_value: Zeroizing::new(String::new()),
            status: SpanVerifyStatus::NotAMatch,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
        }
    }

    pub(super) fn into_outcome(self, meta: ResolvedContextMeta) -> ResolveOutcome {
        ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: self.matched_value,
            status: self.status,
            context_window: self.context_window,
            match_range_in_window: self.match_range_in_window,
            leaf_window_byte_offset: self.leaf_window_byte_offset,
            leaf_coordinates_non_utf8: false,
            metadata: meta,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ads_mask::MaskConfig;
    use ads_reveal::{UserSigBoundary, UserSignatureSpec};
    use ads_types::{Hmac256, Locator};

    use super::*;

    #[test]
    fn f6_best_candidate_truncates_context_window_on_not_a_match() {
        let mut best = BestCandidate::empty();
        let loc = Locator::file_byte_range("file:///a.json", 0, 1);
        let master_key = LedgerMasterKey::from_bytes([0x11u8; 32]);
        let mut req = ResolveLocatorRequest::new(
            Path::new("a.json"),
            &loc,
            "user.sig.secret",
            *master_key.key_id(),
            Hmac256([0u8; 32]),
        );
        req.context_radius_chars = 64;
        let sig = UserSignatureSpec {
            key: String::from("user.sig.secret"),
            literal: String::from("NeverFoundLiteral"),
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        };
        let long_text = "а".repeat(2000);
        let matched = best
            .update_from_text(
                &long_text,
                true,
                &req,
                CatalogRule::UserSignature(&sig),
                &master_key,
            )
            .unwrap();
        assert!(!matched);
        assert_eq!(best.status, SpanVerifyStatus::NotAMatch);
        assert_eq!(best.match_range_in_window, 0..0);
        assert_eq!(best.context_window.chars().count(), 128);
    }

    #[test]
    fn best_candidate_rank_orders_unverifiable_between_plugin_error_and_value_changed() {
        assert!(
            BestCandidate::rank(SpanVerifyStatus::Verified)
                > BestCandidate::rank(SpanVerifyStatus::UnverifiedPluginError)
        );
        assert!(
            BestCandidate::rank(SpanVerifyStatus::UnverifiedPluginError)
                > BestCandidate::rank(SpanVerifyStatus::Unverifiable)
        );
        assert!(
            BestCandidate::rank(SpanVerifyStatus::Unverifiable)
                > BestCandidate::rank(SpanVerifyStatus::ValueChanged)
        );
        assert!(
            BestCandidate::rank(SpanVerifyStatus::ValueChanged)
                > BestCandidate::rank(SpanVerifyStatus::BoundaryBroken)
        );
        assert!(
            BestCandidate::rank(SpanVerifyStatus::BoundaryBroken)
                > BestCandidate::rank(SpanVerifyStatus::NotAMatch)
        );

        let mut best = BestCandidate::empty();
        best.status = SpanVerifyStatus::Unverifiable;
        let loc = Locator::new(
            "file:///test.json",
            vec![
                ads_types::LocatorSegment::JsonPath {
                    path: String::from("$.items[*]"),
                },
                ads_types::LocatorSegment::Utf8Span { start: 0, end: 5 },
            ],
        );
        let master_key = LedgerMasterKey::from_bytes([0x11; 32]);
        let req = ResolveLocatorRequest::new(
            Path::new("test.json"),
            &loc,
            "user.sig.nonmatch",
            *master_key.key_id(),
            Hmac256([0u8; 32]),
        );
        let sig = UserSignatureSpec {
            key: String::from("user.sig.nonmatch"),
            literal: String::from("needle"),
            case_insensitive: false,
            boundary_mode: UserSigBoundary::WholeWord,
            mask_default: MaskConfig::redact('*'),
        };
        best.update_from_text(
            "unrelated text",
            true,
            &req,
            CatalogRule::UserSignature(&sig),
            &master_key,
        )
        .unwrap();
        assert_eq!(best.status, SpanVerifyStatus::Unverifiable);
    }
}
