//! `/ToUnicode` `CMap` parser, standard single-byte PDF font encodings
//! (`WinAnsiEncoding`, `MacRomanEncoding`, `StandardEncoding`), `/Differences`,
//! and Adobe Glyph List (`AGL` / `uniXXXX` / `uXXXX`) mapping.

use std::collections::{BTreeMap, HashMap};

use crate::archive::ContainerQuotaState;
use crate::context::ExtractContext;
use crate::contracts::EscalateReason;
use crate::pdf::parser::{
    PdfDocument, PdfFail, PdfObj, dict_get, hex_val, is_pdf_delim, is_pdf_ws, parse_hex_string,
    parse_name, skip_ws_and_comments,
};

const MAX_BFRANGE_SPAN: u32 = 65_536;
const MAX_CMAP_MAPPINGS: usize = 65_536;
const MAX_CMAP_OPS: usize = 131_072;

/// Decodes raw PDF string character codes into UTF-8 text.
#[derive(Debug, Clone)]
pub(crate) enum FontDecoder {
    ToUnicode(ToUnicodeMap),
    SimpleTable(Vec<Option<String>>),
}

impl FontDecoder {
    pub(crate) fn decode_bytes(&self, raw: &[u8], out: &mut String) {
        match self {
            Self::ToUnicode(map) => map.decode_bytes(raw, out),
            Self::SimpleTable(table) => {
                for &b in raw {
                    if let Some(Some(s)) = table.get(usize::from(b)) {
                        out.push_str(s);
                    }
                }
            }
        }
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
    if let Some(to_unicode_obj) = dict_get(font_dict, b"ToUnicode") {
        let resolved = doc.resolve(to_unicode_obj, quota, ctx)?;
        let PdfObj::Stream { dict, data_offset } = resolved else {
            return Err(PdfFail::Escalate(EscalateReason::UnmappableFont(base_font)));
        };
        let raw = doc.decode_stream_bytes(&dict, data_offset, quota, ctx)?;
        let map = parse_tounicode_cmap(&raw, is_composite)
            .map_err(|()| PdfFail::Escalate(EscalateReason::UnmappableFont(base_font)))?;
        return Ok(FontDecoder::ToUnicode(map));
    }

    // 2. Simple fonts without /ToUnicode: only Type1 / TrueType / MMType1 with known base encoding.
    let is_simple_supported = matches!(
        subtype.as_deref(),
        Some(b"Type1" | b"TrueType" | b"MMType1")
    );
    if !is_simple_supported {
        return Err(PdfFail::Escalate(EscalateReason::UnmappableFont(base_font)));
    }

    let enc_obj = dict_get(font_dict, b"Encoding").ok_or_else(|| {
        PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.clone()))
    })?;
    let resolved_enc = doc.resolve(enc_obj, quota, ctx)?;

    match resolved_enc {
        PdfObj::Name(name) => {
            let table = base_encoding_table(&name).ok_or_else(|| {
                PdfFail::Escalate(EscalateReason::UnmappableFont(base_font.clone()))
            })?;
            Ok(FontDecoder::SimpleTable(table))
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

            Ok(FontDecoder::SimpleTable(table))
        }
        _ => Err(PdfFail::Escalate(EscalateReason::UnmappableFont(base_font))),
    }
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
    codespace_ranges: Vec<(u8, u32, u32)>,
    mappings: HashMap<(u8, u32), String>,
    code_lengths: Vec<u8>,
}

impl ToUnicodeMap {
    fn decode_bytes(&self, raw: &[u8], out: &mut String) {
        let mut pos = 0usize;
        while pos < raw.len() {
            let mut matched_len = None;
            if !self.codespace_ranges.is_empty() {
                for &(len, lo, hi) in &self.codespace_ranges {
                    let len_usize = usize::from(len);
                    if pos + len_usize <= raw.len() {
                        let code = read_be_u32(&raw[pos..pos + len_usize]);
                        if code >= lo && code <= hi {
                            matched_len = Some((len, code));
                            break;
                        }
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
                pos += usize::from(len);
            } else {
                let step = self
                    .code_lengths
                    .first()
                    .copied()
                    .map_or(1, usize::from)
                    .min(raw.len() - pos);
                pos += step.max(1);
            }
        }
    }
}

#[derive(Debug, Clone)]
enum CmapToken {
    Hex(Vec<u8>),
    Name(Vec<u8>),
    Word(Vec<u8>),
    ArrayStart,
    ArrayEnd,
}

pub(crate) fn parse_tounicode_cmap(data: &[u8], is_composite: bool) -> Result<ToUnicodeMap, ()> {
    let tokens = tokenize_cmap(data)?;
    let mut codespace_ranges: Vec<(u8, u32, u32)> = Vec::new();
    let mut mappings: HashMap<(u8, u32), String> = HashMap::new();
    let mut total_ops = 0usize;

    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            CmapToken::Word(w) if w == b"begincodespacerange" => {
                i = parse_codespacerange_section(&tokens, i + 1, &mut codespace_ranges)?;
            }
            CmapToken::Word(w) if w == b"beginbfchar" => {
                i = parse_bfchar_section(&tokens, i + 1, &mut mappings, &mut total_ops)?;
            }
            CmapToken::Word(w) if w == b"beginbfrange" => {
                i = parse_bfrange_section(&tokens, i + 1, &mut mappings, &mut total_ops)?;
            }
            _ => {}
        }
        i += 1;
    }

    if mappings.is_empty() {
        return Err(());
    }

    let mut code_lengths: Vec<u8> = mappings.keys().map(|(len, _)| *len).collect();
    code_lengths.sort_unstable();
    code_lengths.dedup();
    if is_composite {
        code_lengths.sort_by_key(|&len| if len == 2 { 0 } else { len });
    }

    codespace_ranges.sort_by_key(|&(len, _, _)| len);

    Ok(ToUnicodeMap {
        codespace_ranges,
        mappings,
        code_lengths,
    })
}

fn parse_codespacerange_section(
    tokens: &[CmapToken],
    mut i: usize,
    out: &mut Vec<(u8, u32, u32)>,
) -> Result<usize, ()> {
    while i < tokens.len() {
        if matches!(&tokens[i], CmapToken::Word(w) if w == b"endcodespacerange") {
            return Ok(i);
        }
        let CmapToken::Hex(lo_b) = tokens.get(i).ok_or(())? else {
            return Err(());
        };
        let CmapToken::Hex(hi_b) = tokens.get(i + 1).ok_or(())? else {
            return Err(());
        };
        if lo_b.is_empty() || lo_b.len() > 4 || lo_b.len() != hi_b.len() {
            return Err(());
        }
        let len = u8::try_from(lo_b.len()).map_err(|_| ())?;
        let lo = read_be_u32(lo_b);
        let hi = read_be_u32(hi_b);
        if lo <= hi {
            out.push((len, lo, hi));
        }
        i += 2;
    }
    Err(())
}

fn parse_bfchar_section(
    tokens: &[CmapToken],
    mut i: usize,
    mappings: &mut HashMap<(u8, u32), String>,
    total_ops: &mut usize,
) -> Result<usize, ()> {
    while i < tokens.len() {
        if matches!(&tokens[i], CmapToken::Word(w) if w == b"endbfchar") {
            return Ok(i);
        }
        let CmapToken::Hex(src_b) = tokens.get(i).ok_or(())? else {
            return Err(());
        };
        if src_b.is_empty() || src_b.len() > 4 {
            return Err(());
        }
        let src_len = u8::try_from(src_b.len()).map_err(|_| ())?;
        let src_code = read_be_u32(src_b);
        let dst_str = match tokens.get(i + 1).ok_or(())? {
            CmapToken::Hex(dst_b) => decode_cmap_dst_utf16be(dst_b)?,
            CmapToken::Name(name_b) => {
                let s = std::str::from_utf8(name_b).map_err(|_| ())?;
                glyph_name_to_unicode(s).ok_or(())?
            }
            _ => return Err(()),
        };
        *total_ops = total_ops.saturating_add(1);
        if *total_ops > MAX_CMAP_OPS || mappings.len() >= MAX_CMAP_MAPPINGS {
            return Err(());
        }
        mappings.insert((src_len, src_code), dst_str);
        i += 2;
    }
    Err(())
}

fn parse_bfrange_section(
    tokens: &[CmapToken],
    mut i: usize,
    mappings: &mut HashMap<(u8, u32), String>,
    total_ops: &mut usize,
) -> Result<usize, ()> {
    while i < tokens.len() {
        if matches!(&tokens[i], CmapToken::Word(w) if w == b"endbfrange") {
            return Ok(i);
        }
        let CmapToken::Hex(lo_b) = tokens.get(i).ok_or(())? else {
            return Err(());
        };
        let CmapToken::Hex(hi_b) = tokens.get(i + 1).ok_or(())? else {
            return Err(());
        };
        if lo_b.is_empty() || lo_b.len() > 4 || lo_b.len() != hi_b.len() {
            return Err(());
        }
        let src_len = u8::try_from(lo_b.len()).map_err(|_| ())?;
        let lo = read_be_u32(lo_b);
        let hi = read_be_u32(hi_b);
        if lo > hi || hi - lo > MAX_BFRANGE_SPAN {
            return Err(());
        }
        i += 2;

        match tokens.get(i).ok_or(())? {
            CmapToken::Hex(dst_start_b) => {
                let mut dst_bytes = dst_start_b.clone();
                let span = hi - lo;
                let span_usize = usize::try_from(span).map_err(|_| ())?;
                let count = span_usize.saturating_add(1);
                *total_ops = total_ops.saturating_add(count);
                if *total_ops > MAX_CMAP_OPS
                    || mappings.len().saturating_add(count) > MAX_CMAP_MAPPINGS
                {
                    return Err(());
                }
                for offset in 0..=span {
                    let dst_str = decode_cmap_dst_utf16be(&dst_bytes)?;
                    mappings.insert((src_len, lo + offset), dst_str);
                    if offset < span {
                        increment_be_bytes(&mut dst_bytes)?;
                    }
                }
                i += 1;
            }
            CmapToken::ArrayStart => {
                i += 1;
                let mut code = lo;
                while i < tokens.len() {
                    match &tokens[i] {
                        CmapToken::ArrayEnd => {
                            i += 1;
                            break;
                        }
                        CmapToken::Hex(dst_b) => {
                            if code <= hi {
                                *total_ops = total_ops.saturating_add(1);
                                if *total_ops > MAX_CMAP_OPS || mappings.len() >= MAX_CMAP_MAPPINGS
                                {
                                    return Err(());
                                }
                                let dst_str = decode_cmap_dst_utf16be(dst_b)?;
                                mappings.insert((src_len, code), dst_str);
                                code = code.saturating_add(1);
                            }
                            i += 1;
                        }
                        CmapToken::Name(name_b) => {
                            if code <= hi {
                                *total_ops = total_ops.saturating_add(1);
                                if *total_ops > MAX_CMAP_OPS || mappings.len() >= MAX_CMAP_MAPPINGS
                                {
                                    return Err(());
                                }
                                let s = std::str::from_utf8(name_b).map_err(|_| ())?;
                                let dst_str = glyph_name_to_unicode(s).ok_or(())?;
                                mappings.insert((src_len, code), dst_str);
                                code = code.saturating_add(1);
                            }
                            i += 1;
                        }
                        _ => return Err(()),
                    }
                }
            }
            _ => return Err(()),
        }
    }
    Err(())
}

fn tokenize_cmap(data: &[u8]) -> Result<Vec<CmapToken>, ()> {
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        skip_ws_and_comments(data, &mut pos);
        if pos >= data.len() {
            break;
        }
        match data[pos] {
            b'<' => {
                if data.get(pos + 1) == Some(&b'<') {
                    pos += 2;
                } else {
                    let bytes = parse_hex_string(data, &mut pos).map_err(|_| ())?;
                    tokens.push(CmapToken::Hex(bytes));
                }
            }
            b'>' => {
                if data.get(pos + 1) == Some(&b'>') {
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            b'[' => {
                tokens.push(CmapToken::ArrayStart);
                pos += 1;
            }
            b']' => {
                tokens.push(CmapToken::ArrayEnd);
                pos += 1;
            }
            b'/' => {
                let name = parse_name(data, &mut pos).map_err(|_| ())?;
                tokens.push(CmapToken::Name(name));
            }
            b'(' => {
                // Skip literal strings in CMap metadata cleanly
                let _ = crate::pdf::parser::parse_literal_string(data, &mut pos).map_err(|_| ())?;
            }
            b'{' | b'}' => {
                pos += 1;
            }
            _ => {
                let start = pos;
                while pos < data.len() && !is_pdf_ws(data[pos]) && !is_pdf_delim(data[pos]) {
                    pos += 1;
                }
                if pos > start {
                    tokens.push(CmapToken::Word(data[start..pos].to_vec()));
                }
            }
        }
    }
    Ok(tokens)
}

fn decode_cmap_dst_utf16be(bytes: &[u8]) -> Result<String, ()> {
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
    Some(
        chars
            .iter()
            .map(|opt| opt.map(|c| c.to_string()))
            .collect(),
    )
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
        && rest.bytes().all(|b| hex_val(b).is_some())
    {
        let mut units = Vec::with_capacity(rest.len() / 4);
        for chunk in rest.as_bytes().chunks_exact(4) {
            let s = std::str::from_utf8(chunk).ok()?;
            let u = u16::from_str_radix(s, 16).ok()?;
            units.push(u);
        }
        return String::from_utf16(&units).ok();
    }

    // `uXXXX`..`uXXXXXX`
    if let Some(rest) = base.strip_prefix('u')
        && (4..=6).contains(&rest.len())
        && rest.bytes().all(|b| hex_val(b).is_some())
    {
        let code = u32::from_str_radix(rest, 16).ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }

    None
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
        "space" | "nbspace" | "nonbreakingspace" => Some(if name == "space" { ' ' } else { '\u{00A0}' }),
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
        'Ä', 'Å', 'Ç', 'É', 'Ñ', 'Ö', 'Ü', 'á', 'à', 'â', 'ä', 'ã', 'å', 'ç', 'é', 'è',
        'ê', 'ë', 'í', 'ì', 'î', 'ï', 'ñ', 'ó', 'ò', 'ô', 'ö', 'õ', 'ú', 'ù', 'û', 'ü',
        '†', '°', '¢', '£', '§', '•', '¶', 'ß', '®', '©', '™', '´', '¨', '≠', 'Æ', 'Ø',
        '∞', '±', '≤', '≥', '¥', 'µ', '∂', '∑', '∏', 'π', '∫', 'ª', 'º', 'Ω', 'æ', 'ø',
        '¿', '¡', '¬', '√', 'ƒ', '≈', '∆', '«', '»', '…', '\u{00A0}', 'À', 'Ã', 'Õ', 'Œ', 'œ',
        '–', '—', '“', '”', '‘', '’', '÷', '◊', 'ÿ', 'Ÿ', '⁄', '€', '‹', '›', 'ﬁ', 'ﬂ',
        '‡', '·', '‚', '„', '‰', 'Â', 'Ê', 'Á', 'Ë', 'È', 'Í', 'Î', 'Ï', 'Ì', 'Ó', 'Ô',
        '\u{F8FF}', 'Ò', 'Ú', 'Û', 'Ù', 'ı', 'ˆ', '˜', '¯', '˘', '˙', '˚', '¸', '˝', '˛', 'ˇ',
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
