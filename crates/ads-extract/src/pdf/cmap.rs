//! `/ToUnicode` `CMap` parser, standard single-byte PDF font encodings
//! (`WinAnsiEncoding`, `MacRomanEncoding`, `StandardEncoding`), `/Differences`,
//! and Adobe Glyph List (`AGL` / `uniXXXX` / `uXXXX`) mapping.

use std::collections::{BTreeMap, HashMap};

use crate::archive::ContainerQuotaState;
use crate::context::ExtractContext;
use crate::contracts::{EscalateReason, ExtractError};
use crate::pdf::parser::{
    PdfDocument, PdfFail, PdfObj, dict_get, is_pdf_delim, is_pdf_ws, parse_hex_string,
    parse_literal_string, parse_name, skip_ws_and_comments,
};

const MAX_BFRANGE_SPAN: u32 = 65_536;
const MAX_CMAP_MAPPINGS: usize = 65_536;
const MAX_CMAP_OPS: usize = 131_072;
const MAX_CMAP_TOKENS: usize = 524_288;
const MAX_CMAP_STEPS: usize = 1_048_576;
const MAX_CMAP_DST_BYTES: usize = 512;
const MAX_CMAP_STRING_BYTES: usize = 4 * 1024 * 1024;
const MAX_CODESPACE_RANGES: usize = 256;
const DEFAULT_SIMPLE_GLYPH_WIDTH: f64 = 500.0;
const DEFAULT_SPACE_WIDTH: f64 = 278.0;
const DEFAULT_CID_WIDTH: f64 = 1000.0;
const MAX_CID_WIDTH_ENTRIES: usize = 131_072;
const MAX_CID_WIDTH_RANGES: usize = 65_536;
const MAX_CID_WIDTH_STEPS: usize = 262_144;

/// Decoded text metrics for a raw PDF string operand.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FontMeasure {
    pub(crate) width_1000: f64,
    pub(crate) char_count: usize,
    pub(crate) space_count: usize,
}

#[derive(Debug, Clone)]
enum FontEncoding {
    ToUnicode(ToUnicodeMap),
    SimpleTable(Vec<Option<String>>),
}

#[derive(Debug, Clone)]
enum FontWidths {
    Simple {
        first_char: u8,
        widths: Vec<f64>,
        missing_width: f64,
        has_widths: bool,
    },
    Cid {
        default_width: f64,
        individual: HashMap<u32, f64>,
        ranges: Vec<(u32, u32, f64)>,
    },
}

impl FontWidths {
    fn explicit_width_of(&self, code: u32) -> Option<f64> {
        match self {
            Self::Simple {
                first_char,
                widths,
                has_widths,
                ..
            } => {
                if !*has_widths || code < u32::from(*first_char) {
                    return None;
                }
                let idx = usize::try_from(code - u32::from(*first_char)).unwrap_or(usize::MAX);
                widths
                    .get(idx)
                    .map(|&w| if w.is_finite() { w.max(0.0) } else { 0.0 })
            }
            Self::Cid {
                individual, ranges, ..
            } => {
                if let Some(&w) = individual.get(&code) {
                    return Some(if w.is_finite() { w.max(0.0) } else { 0.0 });
                }
                let pos = ranges.partition_point(|&(lo, _, _)| lo <= code);
                if let Some(prev) = pos.checked_sub(1) {
                    let (lo, hi, w) = ranges[prev];
                    if code >= lo && code <= hi {
                        return Some(if w.is_finite() { w.max(0.0) } else { 0.0 });
                    }
                }
                None
            }
        }
    }

    fn width_of(&self, code: u32) -> f64 {
        if let Some(explicit) = self.explicit_width_of(code) {
            return explicit;
        }
        match self {
            Self::Simple {
                missing_width,
                has_widths,
                ..
            } => {
                if *missing_width > 0.0 && missing_width.is_finite() {
                    *missing_width
                } else if !*has_widths && code == 0x20 {
                    DEFAULT_SPACE_WIDTH
                } else {
                    DEFAULT_SIMPLE_GLYPH_WIDTH
                }
            }
            Self::Cid { default_width, .. } => {
                if default_width.is_finite() {
                    default_width.max(0.0)
                } else {
                    DEFAULT_CID_WIDTH
                }
            }
        }
    }

    fn average_positive_width(&self) -> Option<f64> {
        let mut sum = 0.0;
        let mut count = 0usize;
        match self {
            Self::Simple { widths, .. } => {
                for &w in widths {
                    if w > 0.0 && w.is_finite() {
                        sum += w;
                        count += 1;
                    }
                }
            }
            Self::Cid {
                individual, ranges, ..
            } => {
                for &w in individual.values() {
                    if w > 0.0 && w.is_finite() {
                        sum += w;
                        count += 1;
                    }
                }
                for &(_, _, w) in ranges {
                    if w > 0.0 && w.is_finite() {
                        sum += w;
                        count += 1;
                    }
                }
            }
        }
        if count > 0 {
            #[allow(clippy::cast_precision_loss)]
            Some(sum / (count as f64))
        } else {
            None
        }
    }
}

/// Decodes raw PDF string character codes into UTF-8 text and measures glyph advance widths.
#[derive(Debug, Clone)]
pub(crate) struct FontDecoder {
    encoding: FontEncoding,
    widths: FontWidths,
    space_width_1000: f64,
}

impl FontDecoder {
    fn new(encoding: FontEncoding, widths: FontWidths) -> Self {
        let space_width_1000 = compute_space_width(&encoding, &widths);
        Self {
            encoding,
            widths,
            space_width_1000,
        }
    }

    pub(crate) const fn space_width(&self) -> f64 {
        self.space_width_1000
    }

    pub(crate) fn decode_and_measure(&self, raw: &[u8], out: &mut String) -> FontMeasure {
        match &self.encoding {
            FontEncoding::ToUnicode(map) => map.decode_and_measure(raw, &self.widths, out),
            FontEncoding::SimpleTable(table) => {
                let mut measure = FontMeasure::default();
                for &b in raw {
                    if let Some(Some(s)) = table.get(usize::from(b)) {
                        out.push_str(s);
                    }
                    measure.width_1000 += self.widths.width_of(u32::from(b));
                    measure.char_count += 1;
                    if b == 0x20 {
                        measure.space_count += 1;
                    }
                }
                measure
            }
        }
    }
}

fn compute_space_width(encoding: &FontEncoding, widths: &FontWidths) -> f64 {
    let mapped_space_code = match encoding {
        FontEncoding::SimpleTable(table) => {
            if table.get(0x20).and_then(Option::as_deref) == Some(" ") {
                Some(0x20)
            } else {
                table.iter().enumerate().find_map(|(idx, opt)| {
                    (opt.as_deref() == Some(" ")).then(|| u32::try_from(idx).unwrap_or(0x20))
                })
            }
        }
        FontEncoding::ToUnicode(map) => {
            if map.mappings.get(&(1, 0x20)).map(String::as_str) == Some(" ")
                || map.mappings.get(&(2, 0x20)).map(String::as_str) == Some(" ")
            {
                Some(0x20)
            } else {
                map.mappings
                    .iter()
                    .filter(|(_, val)| val.as_str() == " ")
                    .map(|(&(_, code), _)| code)
                    .min()
            }
        }
    };

    if let Some(code) = mapped_space_code
        && let Some(w) = widths.explicit_width_of(code)
        && w > 0.0
        && w.is_finite()
    {
        return w;
    }

    if let Some(avg) = widths.average_positive_width() {
        return (avg * 0.5).clamp(180.0, 600.0);
    }

    match widths {
        FontWidths::Simple { missing_width, .. }
            if *missing_width > 0.0 && missing_width.is_finite() =>
        {
            (*missing_width * 0.5).clamp(180.0, 600.0)
        }
        FontWidths::Cid { default_width, .. }
            if *default_width > 0.0
                && default_width.is_finite()
                && (*default_width - DEFAULT_CID_WIDTH).abs() > 1.0 =>
        {
            (*default_width * 0.5).clamp(180.0, 600.0)
        }
        _ => DEFAULT_SPACE_WIDTH,
    }
}

/// Validates and builds a [`FontDecoder`] from a PDF `/Font` dictionary.
///
/// Strict fail-fast policy: any font without an unambiguous Unicode mapping
/// immediately returns [`EscalateReason::UnmappableFont`].
pub(crate) fn build_font_decoder(
    doc: &mut PdfDocument<'_, '_>,
    font_dict: &BTreeMap<Vec<u8>, PdfObj>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<FontDecoder, PdfFail> {
    let base_font = dict_get(font_dict, b"BaseFont")
        .and_then(PdfObj::as_name)
        .map_or_else(
            || String::from("unknown"),
            |n| String::from_utf8_lossy(n).into_owned(),
        );
    let subtype = match dict_get(font_dict, b"Subtype") {
        Some(obj) => doc
            .resolve(obj, quota, ctx)?
            .as_name()
            .map(ToOwned::to_owned),
        None => None,
    };
    let is_composite = subtype.as_deref() == Some(b"Type0");

    // 1. Prefer explicit /ToUnicode CMap when present.
    let encoding = if let Some(to_unicode_obj) = dict_get(font_dict, b"ToUnicode") {
        let resolved = doc.resolve(to_unicode_obj, quota, ctx)?;
        let PdfObj::Stream { dict, data_offset } = resolved else {
            return Err(PdfFail::Escalate(EscalateReason::UnmappableFont(base_font)));
        };
        let raw = doc.decode_stream_bytes(&dict, data_offset, quota, ctx)?;
        let map = parse_tounicode_cmap(&raw, is_composite, ctx).map_err(|err| match err {
            CmapError::Invalid => PdfFail::Escalate(EscalateReason::UnmappableFont(base_font)),
            CmapError::Hard(e) => PdfFail::Hard(e),
        })?;
        FontEncoding::ToUnicode(map)
    } else {
        // 2. Simple fonts without /ToUnicode: only Type1 / TrueType / MMType1 with known base encoding.
        let is_simple_supported = matches!(
            subtype.as_deref(),
            Some(b"Type1" | b"TrueType" | b"MMType1")
        );
        if !is_simple_supported {
            return Err(PdfFail::Escalate(EscalateReason::UnmappableFont(base_font)));
        }

        let enc_obj = dict_get(font_dict, b"Encoding")
            .ok_or_else(|| PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.clone())))?;
        let resolved_enc = doc.resolve(enc_obj, quota, ctx)?;

        match resolved_enc {
            PdfObj::Name(name) => {
                let table = base_encoding_table(&name).ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.clone()))
                })?;
                FontEncoding::SimpleTable(table)
            }
            PdfObj::Dict(enc_dict) => {
                let base_name_obj = dict_get(&enc_dict, b"BaseEncoding").ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.clone()))
                })?;
                let resolved_base = doc.resolve(base_name_obj, quota, ctx)?;
                let base_name = resolved_base.as_name().ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.clone()))
                })?;
                let mut table = base_encoding_table(base_name).ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.clone()))
                })?;

                if let Some(diffs_obj) = dict_get(&enc_dict, b"Differences") {
                    let resolved_diffs = doc.resolve(diffs_obj, quota, ctx)?;
                    let diffs = resolved_diffs.as_array().ok_or_else(|| {
                        PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.clone()))
                    })?;
                    apply_differences(&mut table, diffs, doc, quota, ctx, &base_font)?;
                }

                FontEncoding::SimpleTable(table)
            }
            _ => return Err(PdfFail::Escalate(EscalateReason::UnmappableFont(base_font))),
        }
    };

    let widths = if is_composite {
        load_cid_font_widths(doc, font_dict, quota, ctx)?
    } else {
        load_simple_font_widths(doc, font_dict, quota, ctx)?
    };

    Ok(FontDecoder::new(encoding, widths))
}

fn resolve_if_ref(
    doc: &mut PdfDocument<'_, '_>,
    obj: &PdfObj,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<PdfObj, PdfFail> {
    if obj.as_ref().is_some() {
        doc.resolve(obj, quota, ctx)
    } else {
        Ok(obj.clone())
    }
}

fn load_simple_font_widths(
    doc: &mut PdfDocument<'_, '_>,
    font_dict: &BTreeMap<Vec<u8>, PdfObj>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<FontWidths, PdfFail> {
    let (first_char, first_char_valid) = match dict_get(font_dict, b"FirstChar") {
        Some(obj) => match doc
            .resolve(obj, quota, ctx)?
            .as_int()
            .and_then(|v| u8::try_from(v).ok())
        {
            Some(fc) => (fc, true),
            None => (0, false),
        },
        None => (0, true),
    };

    let (last_char, last_char_valid) = match dict_get(font_dict, b"LastChar") {
        Some(obj) => match doc
            .resolve(obj, quota, ctx)?
            .as_int()
            .and_then(|v| u8::try_from(v).ok())
        {
            Some(lc) => (lc, true),
            None => (255, false),
        },
        None => (255, true),
    };

    let missing_width = match dict_get(font_dict, b"FontDescriptor") {
        Some(fd_obj) => {
            let resolved_fd = doc.resolve(fd_obj, quota, ctx)?;
            if let Some(fd_dict) = resolved_fd.as_dict()
                && let Some(mw_obj) = dict_get(fd_dict, b"MissingWidth")
            {
                doc.resolve(mw_obj, quota, ctx)?
                    .as_number()
                    .filter(|w| w.is_finite() && *w >= 0.0)
                    .unwrap_or(0.0)
            } else {
                0.0
            }
        }
        None => 0.0,
    };

    let mut widths = Vec::new();
    let mut has_widths = false;
    if first_char_valid
        && last_char_valid
        && last_char >= first_char
        && let Some(widths_obj) = dict_get(font_dict, b"Widths")
    {
        let resolved_w = doc.resolve(widths_obj, quota, ctx)?;
        if let Some(arr) = resolved_w.as_array() {
            has_widths = true;
            let max_count = usize::from(last_char - first_char) + 1;
            let limit = arr.len().min(max_count);
            widths.reserve(limit);
            for (idx, item) in arr.iter().take(limit).enumerate() {
                if idx % 64 == 0 {
                    ctx.check_cancelled()?;
                }
                let val = resolve_if_ref(doc, item, quota, ctx)?
                    .as_number()
                    .filter(|w| w.is_finite() && *w >= 0.0)
                    .unwrap_or(0.0);
                widths.push(val);
            }
        }
    }

    Ok(FontWidths::Simple {
        first_char,
        widths,
        missing_width,
        has_widths,
    })
}

fn load_cid_font_widths(
    doc: &mut PdfDocument<'_, '_>,
    font_dict: &BTreeMap<Vec<u8>, PdfObj>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<FontWidths, PdfFail> {
    let mut default_width = DEFAULT_CID_WIDTH;
    let mut individual = HashMap::new();
    let mut ranges = Vec::new();

    let Some(desc_obj) = dict_get(font_dict, b"DescendantFonts") else {
        return Ok(FontWidths::Cid {
            default_width,
            individual,
            ranges,
        });
    };
    let resolved_desc = doc.resolve(desc_obj, quota, ctx)?;
    let Some(first_cid_ref) = resolved_desc.as_array().and_then(|arr| arr.first()) else {
        return Ok(FontWidths::Cid {
            default_width,
            individual,
            ranges,
        });
    };
    let resolved_cid = doc.resolve(first_cid_ref, quota, ctx)?;
    let Some(cid_dict) = resolved_cid.as_dict() else {
        return Ok(FontWidths::Cid {
            default_width,
            individual,
            ranges,
        });
    };

    if let Some(dw_obj) = dict_get(cid_dict, b"DW")
        && let Some(dw) = doc
            .resolve(dw_obj, quota, ctx)?
            .as_number()
            .filter(|w| w.is_finite() && *w >= 0.0)
    {
        default_width = dw;
    }

    if let Some(w_obj) = dict_get(cid_dict, b"W") {
        let resolved_w = doc.resolve(w_obj, quota, ctx)?;
        if let Some(arr) = resolved_w.as_array() {
            parse_cid_w_array(doc, arr, &mut individual, &mut ranges, quota, ctx)?;
        }
    }

    normalize_cid_ranges(&mut ranges);

    Ok(FontWidths::Cid {
        default_width,
        individual,
        ranges,
    })
}

fn parse_cid_w_array(
    doc: &mut PdfDocument<'_, '_>,
    arr: &[PdfObj],
    individual: &mut HashMap<u32, f64>,
    ranges: &mut Vec<(u32, u32, f64)>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(), PdfFail> {
    let mut idx = 0usize;
    let mut steps = 0usize;
    while idx + 1 < arr.len() && steps < MAX_CID_WIDTH_STEPS {
        if steps % 1024 == 0 {
            ctx.check_cancelled()?;
        }
        steps += 1;

        let Some(start_cid) = resolve_if_ref(doc, &arr[idx], quota, ctx)?
            .as_int()
            .and_then(|v| u32::try_from(v).ok())
        else {
            idx += 1;
            continue;
        };

        let second = resolve_if_ref(doc, &arr[idx + 1], quota, ctx)?;
        if let Some(sub_arr) = second.as_array() {
            for (offset, item) in sub_arr.iter().enumerate() {
                if steps >= MAX_CID_WIDTH_STEPS {
                    break;
                }
                if steps % 1024 == 0 {
                    ctx.check_cancelled()?;
                }
                steps += 1;
                if individual.len() >= MAX_CID_WIDTH_ENTRIES {
                    break;
                }
                let Ok(off_u32) = u32::try_from(offset) else {
                    break;
                };
                let Some(cid) = start_cid.checked_add(off_u32) else {
                    break;
                };
                if let Some(w) = resolve_if_ref(doc, item, quota, ctx)?
                    .as_number()
                    .filter(|w| w.is_finite() && *w >= 0.0)
                {
                    individual.insert(cid, w);
                }
            }
            idx += 2;
        } else if idx + 2 < arr.len()
            && let Some(end_cid) = second.as_int().and_then(|v| u32::try_from(v).ok())
        {
            if start_cid <= end_cid
                && let Some(w) = resolve_if_ref(doc, &arr[idx + 2], quota, ctx)?
                    .as_number()
                    .filter(|w| w.is_finite() && *w >= 0.0)
            {
                if start_cid == end_cid {
                    if individual.len() < MAX_CID_WIDTH_ENTRIES {
                        individual.insert(start_cid, w);
                    }
                } else if ranges.len() < MAX_CID_WIDTH_RANGES {
                    ranges.push((start_cid, end_cid, w));
                }
            }
            idx += 3;
        } else {
            idx += 1;
        }
    }
    Ok(())
}

fn normalize_cid_ranges(ranges: &mut Vec<(u32, u32, f64)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut normalized: Vec<(u32, u32, f64)> = Vec::with_capacity(ranges.len());
    for &(mut lo, hi, w) in ranges.iter() {
        if let Some(last) = normalized.last_mut() {
            if lo <= last.1 {
                if (last.2 - w).abs() < f64::EPSILON {
                    last.1 = last.1.max(hi);
                    continue;
                }
                if last.1 == u32::MAX {
                    continue;
                }
                lo = last.1 + 1;
                if lo > hi {
                    continue;
                }
            } else if lo == last.1.saturating_add(1) && (last.2 - w).abs() < f64::EPSILON {
                last.1 = hi;
                continue;
            }
        }
        normalized.push((lo, hi, w));
    }
    *ranges = normalized;
}

fn apply_differences(
    table: &mut [Option<String>],
    diffs: &[PdfObj],
    doc: &mut PdfDocument<'_, '_>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    base_font: &str,
) -> Result<(), PdfFail> {
    let mut code: Option<usize> = None;
    for item in diffs {
        let resolved = doc.resolve(item, quota, ctx)?;
        match resolved {
            PdfObj::Int(n) => {
                if !(0..=255).contains(&n) {
                    return Err(PdfFail::Escalate(EscalateReason::UnmappableFont(
                        base_font.to_owned(),
                    )));
                }
                code = Some(usize::try_from(n).unwrap_or(255));
            }
            PdfObj::Name(glyph_bytes) => {
                let idx = code.filter(|&c| c <= 255).ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.to_owned()))
                })?;
                let glyph_name = std::str::from_utf8(&glyph_bytes).map_err(|_| {
                    PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.to_owned()))
                })?;
                let mapped = glyph_name_to_unicode(glyph_name).ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.to_owned()))
                })?;
                table[idx] = Some(mapped);
                code = Some(idx + 1);
            }
            _ => {
                return Err(PdfFail::Escalate(EscalateReason::UnmappableFont(
                    base_font.to_owned(),
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct ToUnicodeMap {
    codespace_ranges: Vec<(u8, [u8; 4], [u8; 4])>,
    mappings: HashMap<(u8, u32), String>,
    code_lengths: Vec<u8>,
}

impl ToUnicodeMap {
    fn decode_and_measure(&self, raw: &[u8], widths: &FontWidths, out: &mut String) -> FontMeasure {
        let mut pos = 0usize;
        let mut measure = FontMeasure::default();
        while pos < raw.len() {
            let mut matched_len = None;
            if !self.codespace_ranges.is_empty() {
                for &(len, lo, hi) in &self.codespace_ranges {
                    let len_usize = usize::from(len);
                    if pos + len_usize <= raw.len()
                        && (0..len_usize).all(|k| lo[k] <= raw[pos + k] && raw[pos + k] <= hi[k])
                    {
                        let code = read_be_u32(&raw[pos..pos + len_usize]);
                        matched_len = Some((len, code));
                        break;
                    }
                }
            }
            if matched_len.is_none() {
                for &len in &self.code_lengths {
                    let len_usize = usize::from(len);
                    if pos + len_usize <= raw.len() {
                        let code = read_be_u32(&raw[pos..pos + len_usize]);
                        if self.mappings.contains_key(&(len, code)) {
                            matched_len = Some((len, code));
                            break;
                        }
                    }
                }
            }

            if let Some((len, code)) = matched_len {
                if let Some(s) = self.mappings.get(&(len, code)) {
                    out.push_str(s);
                }
                measure.width_1000 += widths.width_of(code);
                measure.char_count += 1;
                if len == 1 && code == 0x20 {
                    measure.space_count += 1;
                }
                pos += usize::from(len);
            } else {
                let min_len = self
                    .codespace_ranges
                    .first()
                    .map(|&(len, _, _)| len)
                    .or_else(|| self.code_lengths.iter().copied().min())
                    .unwrap_or(1);
                let step = usize::from(min_len).min(raw.len() - pos).max(1);
                let code = read_be_u32(&raw[pos..pos + step]);
                measure.width_1000 += widths.width_of(code);
                measure.char_count += 1;
                if step == 1 && code == 0x20 {
                    measure.space_count += 1;
                }
                pos += step;
            }
        }
        measure
    }
}

enum CmapError {
    Invalid,
    Hard(ExtractError),
}

impl From<ExtractError> for CmapError {
    fn from(err: ExtractError) -> Self {
        Self::Hard(err)
    }
}

enum CmapToken<'a> {
    Hex(Vec<u8>),
    Name(Vec<u8>),
    Word(&'a [u8]),
    ArrayStart,
    ArrayEnd,
}

struct CmapCursor<'a> {
    data: &'a [u8],
    pos: usize,
    tokens_emitted: usize,
    steps: usize,
}

impl<'a> CmapCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            tokens_emitted: 0,
            steps: 0,
        }
    }

    fn next_token(&mut self, ctx: &ExtractContext<'_>) -> Result<Option<CmapToken<'a>>, CmapError> {
        loop {
            if self.steps % 1024 == 0 {
                ctx.check_cancelled()?;
            }
            self.steps += 1;
            if self.steps > MAX_CMAP_STEPS {
                return Err(CmapError::Invalid);
            }
            skip_ws_and_comments(self.data, &mut self.pos);
            if self.pos >= self.data.len() {
                return Ok(None);
            }
            let tok = match self.data[self.pos] {
                b'<' => {
                    if self.data.get(self.pos + 1) == Some(&b'<') {
                        self.pos += 2;
                        continue;
                    }
                    let bytes = parse_hex_string(self.data, &mut self.pos)
                        .map_err(|_| CmapError::Invalid)?;
                    CmapToken::Hex(bytes)
                }
                b'>' => {
                    if self.data.get(self.pos + 1) == Some(&b'>') {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                    continue;
                }
                b'[' => {
                    self.pos += 1;
                    CmapToken::ArrayStart
                }
                b']' => {
                    self.pos += 1;
                    CmapToken::ArrayEnd
                }
                b'/' => {
                    let name =
                        parse_name(self.data, &mut self.pos).map_err(|_| CmapError::Invalid)?;
                    CmapToken::Name(name)
                }
                b'(' => {
                    // Skip literal strings in CMap metadata cleanly
                    let _ = parse_literal_string(self.data, &mut self.pos)
                        .map_err(|_| CmapError::Invalid)?;
                    continue;
                }
                b')' | b'{' | b'}' => {
                    self.pos += 1;
                    continue;
                }
                _ => {
                    let start = self.pos;
                    while self.pos < self.data.len()
                        && !is_pdf_ws(self.data[self.pos])
                        && !is_pdf_delim(self.data[self.pos])
                    {
                        self.pos += 1;
                    }
                    if self.pos > start {
                        CmapToken::Word(&self.data[start..self.pos])
                    } else {
                        self.pos += 1;
                        continue;
                    }
                }
            };
            self.tokens_emitted += 1;
            if self.tokens_emitted > MAX_CMAP_TOKENS {
                return Err(CmapError::Invalid);
            }
            return Ok(Some(tok));
        }
    }
}

fn parse_tounicode_cmap(
    data: &[u8],
    is_composite: bool,
    ctx: &ExtractContext<'_>,
) -> Result<ToUnicodeMap, CmapError> {
    let mut cursor = CmapCursor::new(data);
    let mut codespace_ranges: Vec<(u8, [u8; 4], [u8; 4])> = Vec::new();
    let mut mappings: HashMap<(u8, u32), String> = HashMap::new();
    let mut total_ops = 0usize;
    let mut total_string_bytes = 0usize;

    while let Some(tok) = cursor.next_token(ctx)? {
        match tok {
            CmapToken::Word(w) if w == b"begincodespacerange" => {
                parse_codespacerange_section(&mut cursor, ctx, &mut codespace_ranges)?;
            }
            CmapToken::Word(w) if w == b"beginbfchar" => {
                parse_bfchar_section(
                    &mut cursor,
                    ctx,
                    &mut mappings,
                    &mut total_ops,
                    &mut total_string_bytes,
                )?;
            }
            CmapToken::Word(w) if w == b"beginbfrange" => {
                parse_bfrange_section(
                    &mut cursor,
                    ctx,
                    &mut mappings,
                    &mut total_ops,
                    &mut total_string_bytes,
                )?;
            }
            _ => {}
        }
    }

    if mappings.is_empty() {
        return Err(CmapError::Invalid);
    }

    let mut code_lengths: Vec<u8> = mappings.keys().map(|(len, _)| *len).collect();
    code_lengths.sort_unstable();
    code_lengths.dedup();
    if is_composite {
        code_lengths.sort_by_key(|&len| if len == 2 { 0 } else { len });
    }

    codespace_ranges.sort_unstable();
    codespace_ranges.dedup();

    Ok(ToUnicodeMap {
        codespace_ranges,
        mappings,
        code_lengths,
    })
}

fn parse_codespacerange_section(
    cursor: &mut CmapCursor<'_>,
    ctx: &ExtractContext<'_>,
    out: &mut Vec<(u8, [u8; 4], [u8; 4])>,
) -> Result<(), CmapError> {
    while let Some(tok) = cursor.next_token(ctx)? {
        if matches!(tok, CmapToken::Word(w) if w == b"endcodespacerange") {
            return Ok(());
        }
        let CmapToken::Hex(lo_b) = tok else {
            return Err(CmapError::Invalid);
        };
        let Some(CmapToken::Hex(hi_b)) = cursor.next_token(ctx)? else {
            return Err(CmapError::Invalid);
        };
        if lo_b.is_empty() || lo_b.len() > 4 || lo_b.len() != hi_b.len() {
            return Err(CmapError::Invalid);
        }
        let len_usize = lo_b.len();
        let len = u8::try_from(len_usize).map_err(|_| CmapError::Invalid)?;
        if (0..len_usize).all(|k| lo_b[k] <= hi_b[k]) {
            if out.len() >= MAX_CODESPACE_RANGES {
                return Err(CmapError::Invalid);
            }
            let mut lo = [0u8; 4];
            let mut hi = [0u8; 4];
            lo[..len_usize].copy_from_slice(&lo_b);
            hi[..len_usize].copy_from_slice(&hi_b);
            out.push((len, lo, hi));
        }
    }
    Err(CmapError::Invalid)
}

fn insert_cmap_mapping(
    mappings: &mut HashMap<(u8, u32), String>,
    total_ops: &mut usize,
    total_string_bytes: &mut usize,
    key: (u8, u32),
    dst_str: String,
) -> Result<(), CmapError> {
    *total_ops = total_ops.saturating_add(1);
    *total_string_bytes = total_string_bytes.saturating_add(dst_str.len());
    if *total_ops > MAX_CMAP_OPS
        || mappings.len() >= MAX_CMAP_MAPPINGS
        || *total_string_bytes > MAX_CMAP_STRING_BYTES
    {
        return Err(CmapError::Invalid);
    }
    mappings.insert(key, dst_str);
    Ok(())
}

fn parse_bfchar_section(
    cursor: &mut CmapCursor<'_>,
    ctx: &ExtractContext<'_>,
    mappings: &mut HashMap<(u8, u32), String>,
    total_ops: &mut usize,
    total_string_bytes: &mut usize,
) -> Result<(), CmapError> {
    while let Some(tok) = cursor.next_token(ctx)? {
        if matches!(tok, CmapToken::Word(w) if w == b"endbfchar") {
            return Ok(());
        }
        let CmapToken::Hex(src_b) = tok else {
            return Err(CmapError::Invalid);
        };
        if src_b.is_empty() || src_b.len() > 4 {
            return Err(CmapError::Invalid);
        }
        let src_len = u8::try_from(src_b.len()).map_err(|_| CmapError::Invalid)?;
        let src_code = read_be_u32(&src_b);
        let dst_str = match cursor.next_token(ctx)?.ok_or(CmapError::Invalid)? {
            CmapToken::Hex(dst_b) => {
                decode_cmap_dst_utf16be(&dst_b).map_err(|()| CmapError::Invalid)?
            }
            CmapToken::Name(name_b) => {
                let s = std::str::from_utf8(&name_b).map_err(|_| CmapError::Invalid)?;
                glyph_name_to_unicode(s).ok_or(CmapError::Invalid)?
            }
            _ => return Err(CmapError::Invalid),
        };
        insert_cmap_mapping(
            mappings,
            total_ops,
            total_string_bytes,
            (src_len, src_code),
            dst_str,
        )?;
    }
    Err(CmapError::Invalid)
}

fn parse_bfrange_section(
    cursor: &mut CmapCursor<'_>,
    ctx: &ExtractContext<'_>,
    mappings: &mut HashMap<(u8, u32), String>,
    total_ops: &mut usize,
    total_string_bytes: &mut usize,
) -> Result<(), CmapError> {
    while let Some(tok) = cursor.next_token(ctx)? {
        if matches!(tok, CmapToken::Word(w) if w == b"endbfrange") {
            return Ok(());
        }
        let CmapToken::Hex(lo_b) = tok else {
            return Err(CmapError::Invalid);
        };
        let Some(CmapToken::Hex(hi_b)) = cursor.next_token(ctx)? else {
            return Err(CmapError::Invalid);
        };
        if lo_b.is_empty() || lo_b.len() > 4 || lo_b.len() != hi_b.len() {
            return Err(CmapError::Invalid);
        }
        let src_len = u8::try_from(lo_b.len()).map_err(|_| CmapError::Invalid)?;
        let lo = read_be_u32(&lo_b);
        let hi = read_be_u32(&hi_b);
        if lo > hi || hi - lo > MAX_BFRANGE_SPAN {
            return Err(CmapError::Invalid);
        }

        match cursor.next_token(ctx)?.ok_or(CmapError::Invalid)? {
            CmapToken::Hex(mut dst_bytes) => {
                if dst_bytes.len() > MAX_CMAP_DST_BYTES {
                    return Err(CmapError::Invalid);
                }
                let span = hi - lo;
                let span_usize = usize::try_from(span).map_err(|_| CmapError::Invalid)?;
                let count = span_usize.saturating_add(1);
                if total_ops.saturating_add(count) > MAX_CMAP_OPS
                    || mappings.len().saturating_add(count) > MAX_CMAP_MAPPINGS
                {
                    return Err(CmapError::Invalid);
                }
                for offset in 0..=span {
                    if offset % 1024 == 0 {
                        ctx.check_cancelled()?;
                    }
                    let dst_str =
                        decode_cmap_dst_utf16be(&dst_bytes).map_err(|()| CmapError::Invalid)?;
                    insert_cmap_mapping(
                        mappings,
                        total_ops,
                        total_string_bytes,
                        (src_len, lo + offset),
                        dst_str,
                    )?;
                    if offset < span {
                        increment_be_bytes(&mut dst_bytes).map_err(|()| CmapError::Invalid)?;
                    }
                }
            }
            CmapToken::ArrayStart => {
                let mut code = lo;
                loop {
                    let elem = cursor.next_token(ctx)?.ok_or(CmapError::Invalid)?;
                    match elem {
                        CmapToken::ArrayEnd => break,
                        CmapToken::Hex(dst_b) => {
                            if code <= hi {
                                let dst_str = decode_cmap_dst_utf16be(&dst_b)
                                    .map_err(|()| CmapError::Invalid)?;
                                insert_cmap_mapping(
                                    mappings,
                                    total_ops,
                                    total_string_bytes,
                                    (src_len, code),
                                    dst_str,
                                )?;
                                code = code.saturating_add(1);
                            }
                        }
                        CmapToken::Name(name_b) => {
                            if code <= hi {
                                let s =
                                    std::str::from_utf8(&name_b).map_err(|_| CmapError::Invalid)?;
                                let dst_str = glyph_name_to_unicode(s).ok_or(CmapError::Invalid)?;
                                insert_cmap_mapping(
                                    mappings,
                                    total_ops,
                                    total_string_bytes,
                                    (src_len, code),
                                    dst_str,
                                )?;
                                code = code.saturating_add(1);
                            }
                        }
                        _ => return Err(CmapError::Invalid),
                    }
                }
            }
            _ => return Err(CmapError::Invalid),
        }
    }
    Err(CmapError::Invalid)
}

fn decode_cmap_dst_utf16be(bytes: &[u8]) -> Result<String, ()> {
    if bytes.len() > MAX_CMAP_DST_BYTES {
        return Err(());
    }
    if bytes.is_empty() {
        return Ok(String::new());
    }
    if bytes.len() == 1 {
        return char::from_u32(u32::from(bytes[0]))
            .map(|c| c.to_string())
            .ok_or(());
    }
    if bytes.len() % 2 != 0 {
        return Err(());
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .collect();
    String::from_utf16(&units).map_err(|_| ())
}

fn increment_be_bytes(bytes: &mut [u8]) -> Result<(), ()> {
    for b in bytes.iter_mut().rev() {
        if *b < 0xFF {
            *b += 1;
            return Ok(());
        }
        *b = 0;
    }
    Err(())
}

fn read_be_u32(bytes: &[u8]) -> u32 {
    let mut acc = 0u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
    }
    acc
}

fn base_encoding_table(name: &[u8]) -> Option<Vec<Option<String>>> {
    let chars: &[Option<char>; 256] = match name {
        b"WinAnsiEncoding" => &WIN_ANSI_TABLE,
        b"MacRomanEncoding" => &MAC_ROMAN_TABLE,
        b"StandardEncoding" => &STANDARD_TABLE,
        _ => return None,
    };
    Some(chars.iter().map(|opt| opt.map(|c| c.to_string())).collect())
}

/// Maps an Adobe Glyph Name (`A`, `Euro`, `uniXXXX`, `uXXXX`, `afii10017`, etc.) to Unicode.
pub(crate) fn glyph_name_to_unicode(name: &str) -> Option<String> {
    if name == ".notdef" {
        return Some(String::new());
    }
    // Strip optional glyph suffix (e.g. "A.sc" -> "A") per Adobe Glyph Naming specification.
    let base = name.split('.').next().unwrap_or(name);
    if base.is_empty() {
        return None;
    }

    if let Some(ch) = agl_lookup(base) {
        return Some(ch.to_string());
    }
    if let Some(s) = agl_ligature(base) {
        return Some(String::from(s));
    }

    // `uniXXXX` or `uniXXXXYYYY...` (chunks of 4 uppercase hex digits)
    if let Some(rest) = base.strip_prefix("uni")
        && !rest.is_empty()
        && rest.len() % 4 == 0
        && rest.bytes().all(is_upper_hex_digit)
    {
        let mut units = Vec::with_capacity(rest.len() / 4);
        for chunk in rest.as_bytes().chunks_exact(4) {
            let s = std::str::from_utf8(chunk).ok()?;
            let u = u16::from_str_radix(s, 16).ok()?;
            units.push(u);
        }
        return String::from_utf16(&units).ok();
    }

    // `uXXXX`..`uXXXXXX` (uppercase hex digits)
    if let Some(rest) = base.strip_prefix('u')
        && (4..=6).contains(&rest.len())
        && rest.bytes().all(is_upper_hex_digit)
    {
        let code = u32::from_str_radix(rest, 16).ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }

    None
}

#[inline]
const fn is_upper_hex_digit(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'A'..=b'F')
}

fn agl_ligature(name: &str) -> Option<&'static str> {
    match name {
        "ff" => Some("ff"),
        "fi" => Some("fi"),
        "fl" => Some("fl"),
        "ffi" => Some("ffi"),
        "ffl" => Some("ffl"),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn agl_lookup(name: &str) -> Option<char> {
    if name.len() == 1 {
        let b = name.as_bytes()[0];
        if b.is_ascii_alphanumeric() {
            return Some(char::from(b));
        }
    }
    match name {
        "space" | "nbspace" | "nonbreakingspace" => {
            Some(if name == "space" { ' ' } else { '\u{00A0}' })
        }
        "exclam" => Some('!'),
        "quotedbl" => Some('"'),
        "numbersign" => Some('#'),
        "dollar" => Some('$'),
        "percent" => Some('%'),
        "ampersand" => Some('&'),
        "quotesingle" => Some('\''),
        "parenleft" => Some('('),
        "parenright" => Some(')'),
        "asterisk" => Some('*'),
        "plus" => Some('+'),
        "comma" => Some(','),
        "hyphen" | "minus" => Some(if name == "hyphen" { '-' } else { '\u{2212}' }),
        "period" => Some('.'),
        "slash" => Some('/'),
        "zero" => Some('0'),
        "one" => Some('1'),
        "two" => Some('2'),
        "three" => Some('3'),
        "four" => Some('4'),
        "five" => Some('5'),
        "six" => Some('6'),
        "seven" => Some('7'),
        "eight" => Some('8'),
        "nine" => Some('9'),
        "colon" => Some(':'),
        "semicolon" => Some(';'),
        "less" => Some('<'),
        "equal" => Some('='),
        "greater" => Some('>'),
        "question" => Some('?'),
        "at" => Some('@'),
        "bracketleft" => Some('['),
        "backslash" => Some('\\'),
        "bracketright" => Some(']'),
        "asciicircum" => Some('^'),
        "underscore" => Some('_'),
        "grave" => Some('`'),
        "braceleft" => Some('{'),
        "bar" => Some('|'),
        "braceright" => Some('}'),
        "asciitilde" => Some('~'),
        "Euro" => Some('€'),
        "bullet" => Some('•'),
        "endash" => Some('–'),
        "emdash" => Some('—'),
        "quoteleft" => Some('‘'),
        "quoteright" => Some('’'),
        "quotesinglbase" => Some('‚'),
        "quotedblleft" => Some('“'),
        "quotedblright" => Some('”'),
        "quotedblbase" => Some('„'),
        "dagger" => Some('†'),
        "daggerdbl" => Some('‡'),
        "ellipsis" => Some('…'),
        "perthousand" => Some('‰'),
        "guilsinglleft" => Some('‹'),
        "guilsinglright" => Some('›'),
        "guillemotleft" => Some('«'),
        "guillemotright" => Some('»'),
        "trademark" => Some('™'),
        "copyright" => Some('©'),
        "registered" => Some('®'),
        "section" => Some('§'),
        "paragraph" => Some('¶'),
        "degree" => Some('°'),
        "plusminus" => Some('±'),
        "multiply" => Some('×'),
        "divide" => Some('÷'),
        "exclamdown" => Some('¡'),
        "questiondown" => Some('¿'),
        "cent" => Some('¢'),
        "sterling" => Some('£'),
        "currency" => Some('¤'),
        "yen" => Some('¥'),
        "brokenbar" => Some('¦'),
        "dieresis" => Some('¨'),
        "ordfeminine" => Some('ª'),
        "logicalnot" => Some('¬'),
        "macron" => Some('¯'),
        "twosuperior" => Some('²'),
        "threesuperior" => Some('³'),
        "acute" => Some('´'),
        "mu" => Some('µ'),
        "periodcentered" => Some('·'),
        "cedilla" => Some('¸'),
        "onesuperior" => Some('¹'),
        "ordmasculine" => Some('º'),
        "onequarter" => Some('¼'),
        "onehalf" => Some('½'),
        "threequarters" => Some('¾'),
        "fraction" => Some('⁄'),
        "tilde" => Some('˜'),
        "circumflex" => Some('ˆ'),
        "ring" => Some('˚'),
        "dotlessi" => Some('ı'),
        "Lslash" => Some('Ł'),
        "lslash" => Some('ł'),
        "OE" => Some('Œ'),
        "oe" => Some('œ'),
        "Scaron" => Some('Š'),
        "scaron" => Some('š'),
        "Ydieresis" => Some('Ÿ'),
        "Zcaron" => Some('Ž'),
        "zcaron" => Some('ž'),
        "florin" => Some('ƒ'),
        "germandbls" => Some('ß'),
        "AE" => Some('Æ'),
        "ae" => Some('æ'),
        "Oslash" => Some('Ø'),
        "oslash" => Some('ø'),
        "Eth" => Some('Ð'),
        "eth" => Some('ð'),
        "Thorn" => Some('Þ'),
        "thorn" => Some('þ'),
        "Agrave" => Some('À'),
        "Aacute" => Some('Á'),
        "Acircumflex" => Some('Â'),
        "Atilde" => Some('Ã'),
        "Adieresis" => Some('Ä'),
        "Aring" => Some('Å'),
        "Ccedilla" => Some('Ç'),
        "Egrave" => Some('È'),
        "Eacute" => Some('É'),
        "Ecircumflex" => Some('Ê'),
        "Edieresis" => Some('Ë'),
        "Igrave" => Some('Ì'),
        "Iacute" => Some('Í'),
        "Icircumflex" => Some('Î'),
        "Idieresis" => Some('Ï'),
        "Ntilde" => Some('Ñ'),
        "Ograve" => Some('Ò'),
        "Oacute" => Some('Ó'),
        "Ocircumflex" => Some('Ô'),
        "Otilde" => Some('Õ'),
        "Odieresis" => Some('Ö'),
        "Ugrave" => Some('Ù'),
        "Uacute" => Some('Ú'),
        "Ucircumflex" => Some('Û'),
        "Udieresis" => Some('Ü'),
        "Yacute" => Some('Ý'),
        "agrave" => Some('à'),
        "aacute" => Some('á'),
        "acircumflex" => Some('â'),
        "atilde" => Some('ã'),
        "adieresis" => Some('ä'),
        "aring" => Some('å'),
        "ccedilla" => Some('ç'),
        "egrave" => Some('è'),
        "eacute" => Some('é'),
        "ecircumflex" => Some('ê'),
        "edieresis" => Some('ë'),
        "igrave" => Some('ì'),
        "iacute" => Some('í'),
        "icircumflex" => Some('î'),
        "idieresis" => Some('ï'),
        "ntilde" => Some('ñ'),
        "ograve" => Some('ò'),
        "oacute" => Some('ó'),
        "ocircumflex" => Some('ô'),
        "otilde" => Some('õ'),
        "odieresis" => Some('ö'),
        "ugrave" => Some('ù'),
        "uacute" => Some('ú'),
        "ucircumflex" => Some('û'),
        "udieresis" => Some('ü'),
        "yacute" => Some('ý'),
        "ydieresis" => Some('ÿ'),
        // Numero and Cyrillic `afii` Adobe Glyph List entries (used by Russian Type1/TTF PDFs)
        "afii61352" => Some('№'),
        "afii10017" => Some('А'),
        "afii10018" => Some('Б'),
        "afii10019" => Some('В'),
        "afii10020" => Some('Г'),
        "afii10021" => Some('Д'),
        "afii10022" => Some('Е'),
        "afii10023" => Some('Ё'),
        "afii10024" => Some('Ж'),
        "afii10025" => Some('З'),
        "afii10026" => Some('И'),
        "afii10027" => Some('Й'),
        "afii10028" => Some('К'),
        "afii10029" => Some('Л'),
        "afii10030" => Some('М'),
        "afii10031" => Some('Н'),
        "afii10032" => Some('О'),
        "afii10033" => Some('П'),
        "afii10034" => Some('Р'),
        "afii10035" => Some('С'),
        "afii10036" => Some('Т'),
        "afii10037" => Some('У'),
        "afii10038" => Some('Ф'),
        "afii10039" => Some('Х'),
        "afii10040" => Some('Ц'),
        "afii10041" => Some('Ч'),
        "afii10042" => Some('Ш'),
        "afii10043" => Some('Щ'),
        "afii10044" => Some('Ъ'),
        "afii10045" => Some('Ы'),
        "afii10046" => Some('Ь'),
        "afii10047" => Some('Э'),
        "afii10048" => Some('Ю'),
        "afii10049" => Some('Я'),
        "afii10065" => Some('а'),
        "afii10066" => Some('б'),
        "afii10067" => Some('в'),
        "afii10068" => Some('г'),
        "afii10069" => Some('д'),
        "afii10070" => Some('е'),
        "afii10071" => Some('ё'),
        "afii10072" => Some('ж'),
        "afii10073" => Some('з'),
        "afii10074" => Some('и'),
        "afii10075" => Some('й'),
        "afii10076" => Some('к'),
        "afii10077" => Some('л'),
        "afii10078" => Some('м'),
        "afii10079" => Some('н'),
        "afii10080" => Some('о'),
        "afii10081" => Some('п'),
        "afii10082" => Some('р'),
        "afii10083" => Some('с'),
        "afii10084" => Some('т'),
        "afii10085" => Some('у'),
        "afii10086" => Some('ф'),
        "afii10087" => Some('х'),
        "afii10088" => Some('ц'),
        "afii10089" => Some('ч'),
        "afii10090" => Some('ш'),
        "afii10091" => Some('щ'),
        "afii10092" => Some('ъ'),
        "afii10093" => Some('ы'),
        "afii10094" => Some('ь'),
        "afii10095" => Some('э'),
        "afii10096" => Some('ю'),
        "afii10097" => Some('я'),
        _ => None,
    }
}

const fn build_win_ansi_table() -> [Option<char>; 256] {
    let mut t = [None; 256];
    let mut b: u8 = 0x20;
    while b <= 0x7E {
        t[b as usize] = Some(b as char);
        b += 1;
    }
    t[0x80] = Some('€');
    t[0x82] = Some('‚');
    t[0x83] = Some('ƒ');
    t[0x84] = Some('„');
    t[0x85] = Some('…');
    t[0x86] = Some('†');
    t[0x87] = Some('‡');
    t[0x88] = Some('ˆ');
    t[0x89] = Some('‰');
    t[0x8A] = Some('Š');
    t[0x8B] = Some('‹');
    t[0x8C] = Some('Œ');
    t[0x8E] = Some('Ž');
    t[0x91] = Some('‘');
    t[0x92] = Some('’');
    t[0x93] = Some('“');
    t[0x94] = Some('”');
    t[0x95] = Some('•');
    t[0x96] = Some('–');
    t[0x97] = Some('—');
    t[0x98] = Some('˜');
    t[0x99] = Some('™');
    t[0x9A] = Some('š');
    t[0x9B] = Some('›');
    t[0x9C] = Some('œ');
    t[0x9E] = Some('ž');
    t[0x9F] = Some('Ÿ');
    let mut h: u8 = 0xA0;
    loop {
        t[h as usize] = Some(h as char);
        if h == 0xFF {
            break;
        }
        h += 1;
    }
    t[0xAD] = None;
    t[0xA0] = Some('\u{00A0}');
    t
}

const WIN_ANSI_TABLE: [Option<char>; 256] = build_win_ansi_table();

const fn build_mac_roman_table() -> [Option<char>; 256] {
    const HIGH: [char; 128] = [
        'Ä', 'Å', 'Ç', 'É', 'Ñ', 'Ö', 'Ü', 'á', 'à', 'â', 'ä', 'ã', 'å', 'ç', 'é', 'è', 'ê', 'ë',
        'í', 'ì', 'î', 'ï', 'ñ', 'ó', 'ò', 'ô', 'ö', 'õ', 'ú', 'ù', 'û', 'ü', '†', '°', '¢', '£',
        '§', '•', '¶', 'ß', '®', '©', '™', '´', '¨', '≠', 'Æ', 'Ø', '∞', '±', '≤', '≥', '¥', 'µ',
        '∂', '∑', '∏', 'π', '∫', 'ª', 'º', 'Ω', 'æ', 'ø', '¿', '¡', '¬', '√', 'ƒ', '≈', '∆', '«',
        '»', '…', '\u{00A0}', 'À', 'Ã', 'Õ', 'Œ', 'œ', '–', '—', '“', '”', '‘', '’', '÷', '◊', 'ÿ',
        'Ÿ', '⁄', '€', '‹', '›', 'ﬁ', 'ﬂ', '‡', '·', '‚', '„', '‰', 'Â', 'Ê', 'Á', 'Ë', 'È', 'Í',
        'Î', 'Ï', 'Ì', 'Ó', 'Ô', '\u{F8FF}', 'Ò', 'Ú', 'Û', 'Ù', 'ı', 'ˆ', '˜', '¯', '˘', '˙', '˚',
        '¸', '˝', '˛', 'ˇ',
    ];
    let mut t = [None; 256];
    let mut b: u8 = 0x20;
    while b <= 0x7E {
        t[b as usize] = Some(b as char);
        b += 1;
    }
    let mut j = 0usize;
    while j < 128 {
        t[0x80 + j] = Some(HIGH[j]);
        j += 1;
    }
    t[0xF0] = None;
    t
}

const MAC_ROMAN_TABLE: [Option<char>; 256] = build_mac_roman_table();

const fn build_standard_table() -> [Option<char>; 256] {
    let mut t = [None; 256];
    let mut b: u8 = 0x20;
    while b <= 0x7E {
        t[b as usize] = Some(b as char);
        b += 1;
    }
    t[0x27] = Some('’'); // quoteright in StandardEncoding
    t[0x60] = Some('‘'); // quoteleft in StandardEncoding
    t[0xA1] = Some('¡');
    t[0xA2] = Some('¢');
    t[0xA3] = Some('£');
    t[0xA4] = Some('⁄');
    t[0xA5] = Some('¥');
    t[0xA6] = Some('ƒ');
    t[0xA7] = Some('§');
    t[0xA8] = Some('¤');
    t[0xA9] = Some('\'');
    t[0xAA] = Some('“');
    t[0xAB] = Some('«');
    t[0xAC] = Some('‹');
    t[0xAD] = Some('›');
    t[0xAE] = Some('ﬁ');
    t[0xAF] = Some('ﬂ');
    t[0xB1] = Some('–');
    t[0xB2] = Some('†');
    t[0xB3] = Some('‡');
    t[0xB4] = Some('·');
    t[0xB6] = Some('¶');
    t[0xB7] = Some('•');
    t[0xB8] = Some('‚');
    t[0xB9] = Some('„');
    t[0xBA] = Some('”');
    t[0xBB] = Some('»');
    t[0xBC] = Some('…');
    t[0xBD] = Some('‰');
    t[0xBF] = Some('¿');
    t[0xC1] = Some('`');
    t[0xC2] = Some('´');
    t[0xC3] = Some('ˆ');
    t[0xC4] = Some('˜');
    t[0xC5] = Some('¯');
    t[0xC6] = Some('˘');
    t[0xC7] = Some('˙');
    t[0xC8] = Some('¨');
    t[0xCA] = Some('˚');
    t[0xCB] = Some('¸');
    t[0xCD] = Some('˝');
    t[0xCE] = Some('˛');
    t[0xCF] = Some('ˇ');
    t[0xD0] = Some('—');
    t[0xE1] = Some('Æ');
    t[0xE3] = Some('ª');
    t[0xE8] = Some('Ł');
    t[0xE9] = Some('Ø');
    t[0xEA] = Some('Œ');
    t[0xEB] = Some('º');
    t[0xF1] = Some('æ');
    t[0xF5] = Some('ı');
    t[0xF8] = Some('ł');
    t[0xF9] = Some('ø');
    t[0xFA] = Some('œ');
    t[0xFB] = Some('ß');
    t
}

const STANDARD_TABLE: [Option<char>; 256] = build_standard_table();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cid_ranges_normalize_and_binary_search_correctly() {
        let mut ranges = vec![
            (20, 30, 600.0),
            (10, 15, 500.0),
            (16, 19, 500.0),
            (25, 35, 700.0),
        ];
        normalize_cid_ranges(&mut ranges);
        assert_eq!(
            ranges,
            vec![(10, 19, 500.0), (20, 30, 600.0), (31, 35, 700.0)]
        );

        let fw = FontWidths::Cid {
            default_width: 1000.0,
            individual: HashMap::from([(5, 420.0)]),
            ranges,
        };
        assert_eq!(fw.explicit_width_of(5), Some(420.0));
        assert_eq!(fw.explicit_width_of(10), Some(500.0));
        assert_eq!(fw.explicit_width_of(19), Some(500.0));
        assert_eq!(fw.explicit_width_of(25), Some(600.0));
        assert_eq!(fw.explicit_width_of(31), Some(700.0));
        assert_eq!(fw.explicit_width_of(36), None);
        assert_eq!(fw.width_of(36), 1000.0);
    }
}
