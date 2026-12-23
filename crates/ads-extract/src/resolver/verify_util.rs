//! Shared live 4-step span verification, `EngineProgram` substring search, encoding
//! resolution, and context-window helpers for format-aware [`LocatorResolver`]s.

use std::ops::Range;

use ads_engine_rust::{
    DEFAULT_SCRATCH_MAX_BYTES, EngineProgram, EngineScratch, RuleInput, ScanWindowContext,
    UserDictionaryInput, UserSignatureInput, eq_folded_ascii_cyrillic, fold_ascii_cyrillic_str,
};
use ads_pack::Detector;
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_reveal::{
    DetectorCatalog, EXTERNAL_ANALYZER_MAX_SPAN_BYTES, KeyLookup, LedgerMasterKey,
    ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta, ResolvedLocatorSpan,
    SpanVerifyStatus, UserDictionarySpec, UserRegexSpec, UserSigBoundary, UserSignatureSpec,
    is_external_analyzer_locator, verify_live_span_with_flags,
};
use ads_types::{FindingFlags, Hmac256, NORMALIZER_VERSION_V1};
use ads_validate::{CustomValidator, DictionaryProvider, InMemoryDictionaryProvider};
use encoding_rs::{Encoding, KOI8_R, UTF_8, UTF_16BE, UTF_16LE, WINDOWS_1251, WINDOWS_1252};
use zeroize::Zeroizing;

use crate::source::{PROBE_HEAD_MAX_BYTES, RandomAccessSource};
use crate::text::{DetectedSample, TextEncoding, detect_text_encoding};

pub(crate) const MAX_CONTEXT_RADIUS_CHARS: usize = 65_536;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
const UTF16LE_BOM: [u8; 2] = [0xFF, 0xFE];
const UTF16BE_BOM: [u8; 2] = [0xFE, 0xFF];

#[derive(Clone, Copy)]
pub(crate) enum CatalogRule<'a> {
    Detector {
        detector: &'a Detector,
        dictionaries: Option<&'a dyn DictionaryProvider>,
    },
    UserSignature(&'a UserSignatureSpec),
    UserRegex(&'a UserRegexSpec),
    UserDictionary(&'a UserDictionarySpec),
}

impl<'a> CatalogRule<'a> {
    pub(crate) fn effective_max_match_bytes(self, is_external_analyzer: bool) -> usize {
        if is_external_analyzer {
            EXTERNAL_ANALYZER_MAX_SPAN_BYTES
        } else {
            self.max_match_bytes()
        }
    }

    pub(crate) fn max_match_bytes(self) -> usize {
        match self {
            Self::Detector { detector, .. } => detector
                .pattern
                .as_linear()
                .map_or(0, ads_pattern::LinearPattern::max_match_bytes),
            Self::UserSignature(sig) => {
                if sig.case_insensitive {
                    sig.literal
                        .len()
                        .max(sig.literal.to_lowercase().len())
                        .max(sig.literal.len().saturating_mul(2))
                } else {
                    sig.literal.len()
                }
            }
            Self::UserRegex(regex) => regex.pattern.max_match_bytes(),
            Self::UserDictionary(dict) => dict.max_entry_bytes(),
        }
    }

    pub(crate) const fn mask_default(self) -> ads_reveal::MaskConfig {
        match self {
            Self::Detector { detector, .. } => detector.mask_default,
            Self::UserSignature(sig) => sig.mask_default,
            Self::UserRegex(regex) => regex.mask_default,
            Self::UserDictionary(dict) => dict.mask_default,
        }
    }

    pub(crate) fn detector_key(self) -> &'a str {
        match self {
            Self::Detector { detector, .. } => detector.key.as_str(),
            Self::UserSignature(sig) => sig.key.as_str(),
            Self::UserRegex(regex) => regex.key.as_str(),
            Self::UserDictionary(dict) => dict.key.as_str(),
        }
    }
}

pub(crate) fn lookup_rule<'a>(
    catalog: &'a dyn DetectorCatalog,
    detector_key: &str,
) -> Result<CatalogRule<'a>, Box<ResolveOutcome>> {
    if let Some((detector, dictionaries)) = catalog.get_detector(detector_key) {
        if detector.pattern.is_pcre2() {
            return Err(Box::new(ResolveOutcome::UnsupportedDetector));
        }
        return Ok(CatalogRule::Detector {
            detector,
            dictionaries,
        });
    }
    if let Some(sig) = catalog.get_user_signature(detector_key) {
        return Ok(CatalogRule::UserSignature(sig));
    }
    if let Some(regex) = catalog.get_user_regex(detector_key) {
        return Ok(CatalogRule::UserRegex(regex));
    }
    if let Some(dict) = catalog.get_user_dictionary(detector_key) {
        return Ok(CatalogRule::UserDictionary(dict));
    }
    Err(Box::new(ResolveOutcome::DetectorNotFound))
}

pub(crate) fn preflight_rule_and_key<'a>(
    req: &ResolveLocatorRequest<'_>,
    catalog: &'a dyn DetectorCatalog,
    keys: &dyn KeyLookup,
) -> Result<(CatalogRule<'a>, LedgerMasterKey), Box<ResolveOutcome>> {
    let rule = lookup_rule(catalog, req.detector_key)?;
    let Some(master_key) = keys.lookup_key(&req.key_id) else {
        return Err(Box::new(ResolveOutcome::KeyUnavailable));
    };
    Ok((rule, master_key))
}

const fn user_sig_boundary_rule(mode: UserSigBoundary) -> BoundaryRule {
    match mode {
        UserSigBoundary::Substring => BoundaryRule::new(BoundarySpec::None, BoundarySpec::None),
        UserSigBoundary::WordPrefix => {
            BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::None)
        }
        UserSigBoundary::WholeWord => {
            BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode)
        }
    }
}

fn verify_user_signature_span(
    text: &str,
    span: Range<usize>,
    is_at_start: bool,
    is_at_end: bool,
    sig: &UserSignatureSpec,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> SpanVerifyStatus {
    if span.start > span.end
        || span.end > text.len()
        || !text.is_char_boundary(span.start)
        || !text.is_char_boundary(span.end)
    {
        return SpanVerifyStatus::NotAMatch;
    }
    let span_str = &text[span.start..span.end];
    if sig.literal.is_empty() {
        return SpanVerifyStatus::NotAMatch;
    }
    let matched = if sig.case_insensitive {
        let folded = fold_ascii_cyrillic_str(&sig.literal);
        eq_folded_ascii_cyrillic(span_str.as_bytes(), folded.as_bytes())
    } else {
        span_str == sig.literal
    };
    if !matched {
        return SpanVerifyStatus::NotAMatch;
    }

    let boundary = user_sig_boundary_rule(sig.boundary_mode);
    let starts_at_bof = is_at_start && span.start == 0;
    let ends_at_eof = is_at_end && span.end == text.len();
    if !boundary.check_boundaries(text, span.start, span.end, starts_at_bof, ends_at_eof) {
        return SpanVerifyStatus::BoundaryBroken;
    }

    let normalized = sig.normalizer().normalize(span_str);
    let actual_hmac =
        master_key.compute_value_hmac(&sig.key, NORMALIZER_VERSION_V1, normalized.as_bytes());
    if actual_hmac == expected_value_hmac {
        SpanVerifyStatus::Verified
    } else {
        SpanVerifyStatus::ValueChanged
    }
}

fn verify_user_regex_span(
    text: &str,
    span: Range<usize>,
    is_at_start: bool,
    is_at_end: bool,
    regex: &UserRegexSpec,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> SpanVerifyStatus {
    if span.start > span.end
        || span.end > text.len()
        || !text.is_char_boundary(span.start)
        || !text.is_char_boundary(span.end)
    {
        return SpanVerifyStatus::NotAMatch;
    }
    let span_str = &text[span.start..span.end];
    if !regex.pattern.is_anchored_match(span_str) {
        return SpanVerifyStatus::NotAMatch;
    }

    let boundary = user_sig_boundary_rule(regex.boundary_mode);
    let starts_at_bof = is_at_start && span.start == 0;
    let ends_at_eof = is_at_end && span.end == text.len();
    if !boundary.check_boundaries(text, span.start, span.end, starts_at_bof, ends_at_eof) {
        return SpanVerifyStatus::BoundaryBroken;
    }

    let normalized = regex.normalizer.normalize(span_str);
    let actual_hmac =
        master_key.compute_value_hmac(&regex.key, NORMALIZER_VERSION_V1, normalized.as_bytes());
    if actual_hmac == expected_value_hmac {
        SpanVerifyStatus::Verified
    } else {
        SpanVerifyStatus::ValueChanged
    }
}

fn verify_user_dictionary_span(
    text: &str,
    span: Range<usize>,
    is_at_start: bool,
    is_at_end: bool,
    dict: &UserDictionarySpec,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> SpanVerifyStatus {
    let starts_at_bof = is_at_start && span.start == 0;
    let ends_at_eof = is_at_end && span.end == text.len();
    dict.verify_span_in_text(
        text,
        span,
        starts_at_bof,
        ends_at_eof,
        master_key,
        expected_value_hmac,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_utf8_span_window(
    text: &str,
    span: Range<usize>,
    is_at_start: bool,
    is_at_end: bool,
    rule: CatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<SpanVerifyStatus, Box<ResolveOutcome>> {
    let invalid_status = if is_external_analyzer {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    if span.start > span.end
        || span.end > text.len()
        || !text.is_char_boundary(span.start)
        || !text.is_char_boundary(span.end)
    {
        return Ok(invalid_status);
    }

    let flags = if is_external_analyzer {
        FindingFlags::EXTERNAL_ANALYZER
    } else {
        FindingFlags::EMPTY
    };

    match rule {
        CatalogRule::Detector {
            detector,
            dictionaries,
        } => {
            if (is_at_start || span.start > 0) && (is_at_end || span.end < text.len()) {
                verify_live_span_with_flags(
                    text.as_bytes(),
                    span,
                    detector,
                    flags,
                    dictionaries,
                    custom_validator,
                    master_key,
                    expected_value_hmac,
                )
                .map_err(|_| Box::new(ResolveOutcome::UnsupportedDetector))
            } else {
                let mut adjusted = Zeroizing::new(String::with_capacity(text.len() + 2));
                let mut shift = 0usize;
                if !is_at_start && span.start == 0 {
                    adjusted.push(' ');
                    shift = 1;
                }
                adjusted.push_str(text);
                if !is_at_end && span.end == text.len() {
                    adjusted.push(' ');
                }
                verify_live_span_with_flags(
                    adjusted.as_bytes(),
                    (span.start + shift)..(span.end + shift),
                    detector,
                    flags,
                    dictionaries,
                    custom_validator,
                    master_key,
                    expected_value_hmac,
                )
                .map_err(|_| Box::new(ResolveOutcome::UnsupportedDetector))
            }
        }
        CatalogRule::UserSignature(sig) => Ok(verify_user_signature_span(
            text,
            span,
            is_at_start,
            is_at_end,
            sig,
            master_key,
            expected_value_hmac,
        )),
        CatalogRule::UserRegex(regex) => Ok(verify_user_regex_span(
            text,
            span,
            is_at_start,
            is_at_end,
            regex,
            master_key,
            expected_value_hmac,
        )),
        CatalogRule::UserDictionary(dict) => Ok(verify_user_dictionary_span(
            text,
            span,
            is_at_start,
            is_at_end,
            dict,
            master_key,
            expected_value_hmac,
        )),
    }
}

fn compile_catalog_rule_program(
    rule: CatalogRule<'_>,
) -> Result<EngineProgram, Box<ResolveOutcome>> {
    let empty_dicts = InMemoryDictionaryProvider::new();
    let synthetic_det = match rule {
        CatalogRule::UserRegex(regex) => Some(regex.to_synthetic_detector()),
        _ => None,
    };
    match rule {
        CatalogRule::Detector {
            detector,
            dictionaries,
        } => EngineProgram::compile(
            &[RuleInput {
                detector,
                dictionaries: dictionaries.unwrap_or(&empty_dicts),
            }],
            &[],
        ),
        CatalogRule::UserSignature(sig) => EngineProgram::compile(
            &[],
            &[UserSignatureInput {
                literal: &sig.literal,
                boundary_mode: sig.boundary_mode,
                case_insensitive: sig.case_insensitive,
            }],
        ),
        CatalogRule::UserRegex(_) => EngineProgram::compile(
            &[RuleInput {
                detector: synthetic_det.as_ref().expect("synthetic detector built"),
                dictionaries: &empty_dicts,
            }],
            &[],
        ),
        CatalogRule::UserDictionary(dict) => EngineProgram::compile_with_dictionaries(
            &[],
            &[],
            &[UserDictionaryInput {
                entries: dict.entries(),
                boundary_mode: dict.boundary_mode,
                case_insensitive: dict.case_insensitive,
            }],
        ),
    }
    .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn search_and_verify_in_text(
    text: &str,
    is_cell: bool,
    rule: CatalogRule<'_>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Range<usize>, Zeroizing<String>, SpanVerifyStatus), Box<ResolveOutcome>> {
    if text.is_empty() {
        return Ok((
            0..0,
            Zeroizing::new(String::new()),
            SpanVerifyStatus::NotAMatch,
        ));
    }

    let program = compile_catalog_rule_program(rule)?;

    let mut scratch = EngineScratch::new(&program, DEFAULT_SCRATCH_MAX_BYTES)
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
    let ctx = ScanWindowContext {
        text,
        core_range: 0..text.len(),
        is_bof: true,
        is_eof: true,
        is_cell,
    };
    let candidates = program
        .scan_window(&mut scratch, &ctx)
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;

    let mut best_mismatch: Option<(Range<usize>, SpanVerifyStatus)> = None;
    for &cand in candidates {
        let span = cand.start..cand.end;
        let status = verify_utf8_span_window(
            text,
            span.clone(),
            true,
            true,
            rule,
            false,
            custom_validator,
            master_key,
            expected_value_hmac,
        )?;
        match status {
            SpanVerifyStatus::Verified | SpanVerifyStatus::UnverifiedPluginError => {
                let matched = Zeroizing::new(String::from(&text[span.clone()]));
                return Ok((span, matched, status));
            }
            SpanVerifyStatus::Unverifiable => {
                best_mismatch = Some((span, status));
            }
            SpanVerifyStatus::ValueChanged => {
                if !matches!(best_mismatch, Some((_, SpanVerifyStatus::Unverifiable))) {
                    best_mismatch = Some((span, status));
                }
            }
            SpanVerifyStatus::BoundaryBroken => {
                if !matches!(
                    best_mismatch,
                    Some((
                        _,
                        SpanVerifyStatus::Unverifiable | SpanVerifyStatus::ValueChanged
                    ))
                ) {
                    best_mismatch = Some((span, status));
                }
            }
            SpanVerifyStatus::NotAMatch => {}
        }
    }

    if let Some((span, status)) = best_mismatch {
        let matched = Zeroizing::new(String::from(&text[span.clone()]));
        Ok((span, matched, status))
    } else {
        Ok((
            0..0,
            Zeroizing::new(String::new()),
            SpanVerifyStatus::NotAMatch,
        ))
    }
}

pub(crate) fn resolve_text_from_cell_or_node(
    text: &str,
    is_cell: bool,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
    meta: ResolvedContextMeta,
) -> ResolveOutcome {
    if is_external_analyzer_locator(req.finding_flags, req.locator) {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: SpanVerifyStatus::Unverifiable,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: meta,
        });
    }

    let (span, matched_value, status) = match search_and_verify_in_text(
        text,
        is_cell,
        rule,
        req.custom_validator,
        master_key,
        req.expected_value_hmac,
    ) {
        Ok(res) => res,
        Err(err) => return *err,
    };

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let (context_window, match_range_in_window, leaf_window_byte_offset) =
        if span.start < span.end || !matched_value.is_empty() {
            let (win, range) = build_context_window(text, span.clone(), radius);
            let off = u64::try_from(span.start.saturating_sub(range.start)).unwrap_or(0);
            (win, range, off)
        } else {
            let truncated = head_chars(text, radius.saturating_mul(2).max(128));
            (Zeroizing::new(String::from(truncated)), 0..0, 0)
        };

    ResolveOutcome::Resolved(ResolvedLocatorSpan {
        matched_value,
        status,
        context_window,
        match_range_in_window,
        leaf_window_byte_offset,
        leaf_coordinates_non_utf8: false,
        metadata: meta,
    })
}

pub(crate) fn verify_leaf_text_with_optional_range(
    text: &str,
    byte_range: Option<(u64, u64)>,
    is_cell: bool,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
    meta: ResolvedContextMeta,
) -> ResolveOutcome {
    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let invalid_status = if is_ext {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    if let Some((raw_start, raw_end)) = byte_range {
        let len_u64 = text.len() as u64;
        let max_match = rule.effective_max_match_bytes(is_ext) as u64;
        if raw_start > raw_end || raw_end > len_u64 || (raw_end - raw_start) > max_match {
            return ResolveOutcome::Resolved(ResolvedLocatorSpan {
                matched_value: Zeroizing::new(String::new()),
                status: invalid_status,
                context_window: Zeroizing::new(String::new()),
                match_range_in_window: 0..0,
                leaf_window_byte_offset: 0,
                leaf_coordinates_non_utf8: false,
                metadata: meta,
            });
        }
        let s = usize::try_from(raw_start).unwrap_or(0);
        let e = usize::try_from(raw_end).unwrap_or(0);
        if !text.is_char_boundary(s) || !text.is_char_boundary(e) {
            return ResolveOutcome::Resolved(ResolvedLocatorSpan {
                matched_value: Zeroizing::new(String::new()),
                status: invalid_status,
                context_window: Zeroizing::new(String::new()),
                match_range_in_window: 0..0,
                leaf_window_byte_offset: 0,
                leaf_coordinates_non_utf8: false,
                metadata: meta,
            });
        }
        let status = match verify_utf8_span_window(
            text,
            s..e,
            true,
            true,
            rule,
            is_ext,
            req.custom_validator,
            master_key,
            req.expected_value_hmac,
        ) {
            Ok(st) => st,
            Err(err) => return *err,
        };
        let matched_value = Zeroizing::new(String::from(&text[s..e]));
        let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
        let (context_window, match_range_in_window) = build_context_window(text, s..e, radius);
        let leaf_window_byte_offset =
            u64::try_from(s.saturating_sub(match_range_in_window.start)).unwrap_or(0);
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value,
            status,
            context_window,
            match_range_in_window,
            leaf_window_byte_offset,
            leaf_coordinates_non_utf8: false,
            metadata: meta,
        });
    }
    resolve_text_from_cell_or_node(text, is_cell, req, rule, master_key, meta)
}

pub(crate) fn tail_chars(s: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    let mut count = 0usize;
    for (idx, _) in s.char_indices().rev() {
        count += 1;
        if count == max_chars {
            return &s[idx..];
        }
    }
    s
}

pub(crate) fn head_chars(s: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

pub(crate) fn build_context_window(
    full_text: &str,
    span: Range<usize>,
    radius_chars: usize,
) -> (Zeroizing<String>, Range<usize>) {
    let prefix = &full_text[..span.start];
    let matched = &full_text[span.start..span.end];
    let suffix = &full_text[span.end..];
    build_prefixed_context_window(prefix, matched, suffix, radius_chars)
}

pub(crate) fn build_prefixed_context_window(
    prefix: &str,
    matched: &str,
    suffix: &str,
    radius_chars: usize,
) -> (Zeroizing<String>, Range<usize>) {
    let trimmed_prefix = tail_chars(prefix, radius_chars);
    let trimmed_suffix = head_chars(suffix, radius_chars);
    let mut window = Zeroizing::new(String::with_capacity(
        trimmed_prefix.len() + matched.len() + trimmed_suffix.len(),
    ));
    window.push_str(trimmed_prefix);
    let match_start = window.len();
    window.push_str(matched);
    let match_end = window.len();
    window.push_str(trimmed_suffix);
    (window, match_start..match_end)
}

pub(crate) fn parse_encoding_label(label: &str) -> Result<TextEncoding, String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err(String::from("empty encoding label"));
    }
    let normalized = match trimmed.to_ascii_lowercase().as_str() {
        "cp-1251" | "cp_1251" | "cp1251" => "windows-1251",
        "cp-1252" | "cp_1252" | "cp1252" => "windows-1252",
        "koi8r" | "koi8_r" => "koi8-r",
        "utf16le" | "utf-16-le" | "utf_16le" | "utf_16_le" => "utf-16le",
        "utf16be" | "utf-16-be" | "utf_16be" | "utf_16_be" => "utf-16be",
        "utf8" | "utf_8" => "utf-8",
        _ => trimmed,
    };
    let enc = Encoding::for_label(normalized.as_bytes())
        .ok_or_else(|| format!("unsupported encoding: {label}"))?;
    if enc == UTF_8 {
        Ok(TextEncoding::Utf8)
    } else if enc == UTF_16LE {
        Ok(TextEncoding::Utf16Le)
    } else if enc == UTF_16BE {
        Ok(TextEncoding::Utf16Be)
    } else if enc == WINDOWS_1251 {
        Ok(TextEncoding::Windows1251)
    } else if enc == KOI8_R {
        Ok(TextEncoding::Koi8R)
    } else if enc == WINDOWS_1252 {
        Ok(TextEncoding::Windows1252)
    } else if enc.is_single_byte() {
        Ok(TextEncoding::Other(enc))
    } else {
        Err(format!("unsupported encoding: {label}"))
    }
}

pub(crate) fn bom_len_for_encoding(encoding: TextEncoding, head: &[u8]) -> usize {
    match encoding {
        TextEncoding::Utf8 if head.starts_with(&UTF8_BOM) => UTF8_BOM.len(),
        TextEncoding::Utf16Le if head.starts_with(&UTF16LE_BOM) => UTF16LE_BOM.len(),
        TextEncoding::Utf16Be if head.starts_with(&UTF16BE_BOM) => UTF16BE_BOM.len(),
        _ => 0,
    }
}

pub(crate) fn decode_without_bom(encoding: TextEncoding, bytes: &[u8]) -> String {
    match encoding {
        TextEncoding::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
        _ => encoding
            .encoding_rs()
            .decode_without_bom_handling(bytes)
            .0
            .into_owned(),
    }
}

pub(crate) fn skip_leading_utf8_continuations(bytes: &[u8]) -> &[u8] {
    let mut skip = 0usize;
    while skip < 3 && skip < bytes.len() && (bytes[skip] & 0xC0) == 0x80 {
        skip += 1;
    }
    &bytes[skip..]
}

pub(crate) fn trim_trailing_incomplete_utf8(bytes: &[u8]) -> &[u8] {
    let len = bytes.len();
    let search_start = len.saturating_sub(4);
    for idx in (search_start..len).rev() {
        if (bytes[idx] & 0xC0) != 0x80 {
            let expected = match bytes[idx].leading_ones() {
                2 => 2,
                3 => 3,
                4 => 4,
                _ => 1,
            };
            if idx + expected > len {
                return &bytes[..idx];
            }
            return bytes;
        }
    }
    bytes
}

fn skip_leading_utf16_low_surrogate(bytes: &[u8], big_endian: bool) -> &[u8] {
    if bytes.len() >= 2 {
        let unit = if big_endian {
            u16::from_be_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_le_bytes([bytes[0], bytes[1]])
        };
        if matches!(unit, 0xDC00..=0xDFFF) {
            return &bytes[2..];
        }
    }
    bytes
}

fn trim_trailing_incomplete_utf16(bytes: &[u8], big_endian: bool) -> &[u8] {
    let even_len = bytes.len() & !1;
    if even_len >= 2 {
        let unit = if big_endian {
            u16::from_be_bytes([bytes[even_len - 2], bytes[even_len - 1]])
        } else {
            u16::from_le_bytes([bytes[even_len - 2], bytes[even_len - 1]])
        };
        if matches!(unit, 0xD800..=0xDBFF) {
            return &bytes[..even_len - 2];
        }
    }
    &bytes[..even_len]
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_raw_slice_in_window(
    win_bytes: &[u8],
    win_start: u64,
    win_end: u64,
    file_len: u64,
    bom_len: usize,
    raw_start: u64,
    raw_end: u64,
    encoding: TextEncoding,
    rule: CatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Zeroizing<String>, SpanVerifyStatus), Box<ResolveOutcome>> {
    let invalid_status = if is_external_analyzer {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let Ok(rel_start) = usize::try_from(raw_start.saturating_sub(win_start)) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };
    let Ok(rel_end) = usize::try_from(raw_end.saturating_sub(win_start)) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };
    if raw_start < win_start || rel_start > rel_end || rel_end > win_bytes.len() {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    }

    let min_start = u64::try_from(bom_len).unwrap_or(0);
    let is_at_start = win_start <= min_start;
    let is_at_end = win_end >= file_len;

    let (prefix_bytes, suffix_bytes) = align_window_affix_bytes(
        &win_bytes[..rel_start],
        &win_bytes[rel_end..],
        win_start,
        bom_len,
        is_at_start,
        is_at_end,
        encoding,
    );
    let span_bytes = &win_bytes[rel_start..rel_end];
    if is_external_analyzer
        && encoding == TextEncoding::Utf8
        && std::str::from_utf8(span_bytes).is_err()
    {
        return Ok((
            Zeroizing::new(String::new()),
            SpanVerifyStatus::Unverifiable,
        ));
    }

    let prefix_str = Zeroizing::new(decode_without_bom(encoding, prefix_bytes));
    let span_str = Zeroizing::new(decode_without_bom(encoding, span_bytes));
    let suffix_str = Zeroizing::new(decode_without_bom(encoding, suffix_bytes));

    let mut combined = Zeroizing::new(String::with_capacity(
        prefix_str.len() + span_str.len() + suffix_str.len(),
    ));
    combined.push_str(&prefix_str);
    let span_s = combined.len();
    combined.push_str(&span_str);
    let span_e = combined.len();
    combined.push_str(&suffix_str);

    let status = verify_utf8_span_window(
        &combined,
        span_s..span_e,
        is_at_start,
        is_at_end,
        rule,
        is_external_analyzer,
        custom_validator,
        master_key,
        expected_value_hmac,
    )?;

    Ok((span_str, status))
}

pub(crate) fn align_window_affix_bytes<'a>(
    mut prefix_bytes: &'a [u8],
    mut suffix_bytes: &'a [u8],
    win_start: u64,
    bom_len: usize,
    is_at_start: bool,
    is_at_end: bool,
    encoding: TextEncoding,
) -> (&'a [u8], &'a [u8]) {
    if win_start == 0 && bom_len > 0 && prefix_bytes.len() >= bom_len {
        prefix_bytes = &prefix_bytes[bom_len..];
    }
    if encoding == TextEncoding::Utf8 {
        if !is_at_start {
            prefix_bytes = skip_leading_utf8_continuations(prefix_bytes);
        }
        if !is_at_end {
            suffix_bytes = trim_trailing_incomplete_utf8(suffix_bytes);
        }
    } else if encoding.is_utf16() {
        let be = encoding == TextEncoding::Utf16Be;
        if !is_at_start {
            prefix_bytes = skip_leading_utf16_low_surrogate(prefix_bytes, be);
        }
        if !is_at_end {
            suffix_bytes = trim_trailing_incomplete_utf16(suffix_bytes, be);
        }
    }
    (prefix_bytes, suffix_bytes)
}

fn detect_source_encoding(
    source: &dyn RandomAccessSource,
    total_len: u64,
    explicit_encoding: Option<&str>,
) -> Result<(TextEncoding, usize), Box<ResolveOutcome>> {
    if let Some(label) = explicit_encoding {
        let head_len = usize::try_from(total_len.min(3)).unwrap_or(0);
        let mut head = [0u8; 3];
        if head_len > 0
            && let Err(e) = source.read_exact_at(0, &mut head[..head_len])
        {
            return Err(Box::new(ResolveOutcome::IoError(e.to_string())));
        }
        let encoding =
            parse_encoding_label(label).map_err(|msg| Box::new(ResolveOutcome::IoError(msg)))?;
        let bom_len = bom_len_for_encoding(encoding, &head[..head_len]);
        return Ok((encoding, bom_len));
    }

    let head_len =
        usize::try_from(total_len.min(PROBE_HEAD_MAX_BYTES as u64)).unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0
        && let Err(e) = source.read_exact_at(0, &mut head)
    {
        return Err(Box::new(ResolveOutcome::IoError(e.to_string())));
    }
    let has_more = total_len > u64::try_from(head_len).unwrap_or(u64::MAX);
    match detect_text_encoding(&head, has_more) {
        DetectedSample::Text { encoding, bom_len } => Ok((encoding, bom_len)),
        DetectedSample::Binary => {
            let bom_len = bom_len_for_encoding(TextEncoding::Utf8, &head);
            Ok((TextEncoding::Utf8, bom_len))
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn resolve_flat_range_from_source(
    source: &dyn RandomAccessSource,
    raw_start: u64,
    raw_end: u64,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
    meta: ResolvedContextMeta,
) -> ResolveOutcome {
    let total_len = source.len();
    let (encoding, bom_len) =
        match detect_source_encoding(source, total_len, req.encoding.as_deref()) {
            Ok(v) => v,
            Err(outcome) => return *outcome,
        };

    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let invalid_status = if is_ext {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let max_match = rule.effective_max_match_bytes(is_ext);
    let max_raw_span = if encoding.is_utf16() {
        max_match.saturating_mul(2)
    } else {
        max_match
    };

    if raw_start > raw_end || raw_end > total_len || (raw_end - raw_start) > max_raw_span as u64 {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: invalid_status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: encoding != TextEncoding::Utf8,
            metadata: meta,
        });
    }

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let bytes_per_char: u64 = if encoding == TextEncoding::Utf8 || encoding.is_utf16() {
        4
    } else {
        1
    };
    let raw_pad = (radius as u64)
        .saturating_mul(bytes_per_char)
        .saturating_add(16);
    let (win_start, win_end) = if encoding.is_utf16() {
        let s = (raw_start.saturating_sub(raw_pad) & !1).min(raw_start);
        let raw_e = raw_end.saturating_add(raw_pad);
        let e = if raw_e >= total_len {
            total_len
        } else {
            (raw_e & !1).max(raw_end)
        };
        (s, e)
    } else {
        (
            raw_start.saturating_sub(raw_pad),
            raw_end.saturating_add(raw_pad).min(total_len),
        )
    };

    let Ok(win_len) = usize::try_from(win_end - win_start) else {
        return ResolveOutcome::IoError(String::from("window length overflow"));
    };
    let mut win_bytes = Zeroizing::new(vec![0u8; win_len]);
    if win_len > 0
        && let Err(e) = source.read_exact_at(win_start, &mut win_bytes)
    {
        return ResolveOutcome::IoError(e.to_string());
    }

    let (matched_value, status) = match verify_raw_slice_in_window(
        &win_bytes,
        win_start,
        win_end,
        total_len,
        bom_len,
        raw_start,
        raw_end,
        encoding,
        rule,
        is_ext,
        req.custom_validator,
        master_key,
        req.expected_value_hmac,
    ) {
        Ok(res) => res,
        Err(err) => return *err,
    };

    let rel_start = usize::try_from(raw_start - win_start)
        .unwrap_or(0)
        .min(win_bytes.len());
    let rel_end = usize::try_from(raw_end - win_start)
        .unwrap_or(win_bytes.len())
        .min(win_bytes.len())
        .max(rel_start);
    let (prefix_bytes, suffix_bytes) = align_window_affix_bytes(
        &win_bytes[..rel_start],
        &win_bytes[rel_end..],
        win_start,
        bom_len,
        win_start == 0,
        win_end >= total_len,
        encoding,
    );

    let prefix_str = Zeroizing::new(decode_without_bom(encoding, prefix_bytes));
    let suffix_str = Zeroizing::new(decode_without_bom(encoding, suffix_bytes));
    let (context_window, match_range_in_window) =
        build_prefixed_context_window(&prefix_str, &matched_value, &suffix_str, radius);
    let leaf_window_byte_offset =
        raw_start.saturating_sub(u64::try_from(match_range_in_window.start).unwrap_or(0));

    ResolveOutcome::Resolved(ResolvedLocatorSpan {
        matched_value,
        status,
        context_window,
        match_range_in_window,
        leaf_window_byte_offset,
        leaf_coordinates_non_utf8: encoding != TextEncoding::Utf8,
        metadata: meta,
    })
}
