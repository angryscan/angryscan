//! Post-scan streaming `SARIF 2.1.0` exporter with single-pass O(1)-RAM per-object
//! `startLine`/`startColumn` computation for flat `[FileByteRange]` locators and `logicalLocations`.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use ads_reveal::{extract_flat_file_range, parse_file_uri_to_path};
use ads_store::{ScanMeta, ScanStore};

use crate::error::ExportError;
use crate::format_util::{
    SarifMessage, SarifResult, SarifResultProperties, format_hmac_hex, locator_to_sarif_location,
    severity_to_sarif_level, write_sarif_stream_prefix,
};

use super::{
    ManifestMetaTable, PostScanExportOptions, for_each_affected_object_findings,
    resolve_finding_raw_value,
};

const LINE_SCAN_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEncoding {
    ByteUtf8,
    SingleByte,
    Utf16Le,
    Utf16Be,
}

impl LineEncoding {
    fn from_label_and_file(label: Option<&str>, file: &mut File, file_len: u64) -> (Self, u64) {
        if let Some(enc) = label {
            let lower = enc.trim().to_ascii_lowercase();
            if lower == "utf-16le" || lower == "utf-16-le" {
                let bom = if file_len >= 2 && read_two_bytes(file) == Some([0xFF, 0xFE]) {
                    2
                } else {
                    0
                };
                return (Self::Utf16Le, bom);
            }
            if lower == "utf-16be" || lower == "utf-16-be" {
                let bom = if file_len >= 2 && read_two_bytes(file) == Some([0xFE, 0xFF]) {
                    2
                } else {
                    0
                };
                return (Self::Utf16Be, bom);
            }
            if lower != "utf-8" && lower != "utf8" && lower != "ascii" && lower != "us-ascii" {
                return (Self::SingleByte, 0);
            }
        } else if file_len >= 2 {
            match read_two_bytes(file) {
                Some([0xFF, 0xFE]) => return (Self::Utf16Le, 2),
                Some([0xFE, 0xFF]) => return (Self::Utf16Be, 2),
                _ => {}
            }
        }

        let utf8_bom = check_bom_if_utf8(file).unwrap_or(0);
        (Self::ByteUtf8, utf8_bom)
    }
}

fn check_bom_if_utf8(file: &mut File) -> io::Result<u64> {
    file.seek(SeekFrom::Start(0))?;
    let mut bom = [0u8; 3];
    let n = file.read(&mut bom)?;
    file.seek(SeekFrom::Start(0))?;
    if n == 3 && bom == [0xEF, 0xBB, 0xBF] {
        Ok(3)
    } else {
        Ok(0)
    }
}

fn read_two_bytes(file: &mut File) -> Option<[u8; 2]> {
    let mut buf = [0u8; 2];
    if file.seek(SeekFrom::Start(0)).is_err() {
        return None;
    }
    let n = file.read(&mut buf).ok()?;
    let _ = file.seek(SeekFrom::Start(0));
    if n == 2 { Some(buf) } else { None }
}

const fn decode_utf16_unit(b0: u8, b1: u8, big_endian: bool) -> u16 {
    if big_endian {
        u16::from_be_bytes([b0, b1])
    } else {
        u16::from_le_bytes([b0, b1])
    }
}

struct LineColCursor<'a> {
    targets: &'a [u64],
    target_idx: usize,
    offset: u64,
    line: u64,
    col: u64,
    resolved: HashMap<u64, (u64, u64)>,
}

impl<'a> LineColCursor<'a> {
    fn new(targets: &'a [u64], bom_start: u64) -> Self {
        let mut resolved = HashMap::with_capacity(targets.len());
        let mut target_idx = 0usize;
        while target_idx < targets.len() && targets[target_idx] < bom_start {
            resolved.insert(targets[target_idx], (1, 1));
            target_idx += 1;
        }
        Self {
            targets,
            target_idx,
            offset: bom_start,
            line: 1,
            col: 1,
            resolved,
        }
    }

    fn resolve_at(&mut self, span_bytes: u64) {
        while self.target_idx < self.targets.len()
            && self.targets[self.target_idx] >= self.offset
            && self.targets[self.target_idx] < self.offset + span_bytes
        {
            self.resolved
                .insert(self.targets[self.target_idx], (self.line, self.col));
            self.target_idx += 1;
        }
    }

    fn finish_eof(&mut self) {
        while self.target_idx < self.targets.len() && self.targets[self.target_idx] == self.offset {
            self.resolved.insert(self.offset, (self.line, self.col));
            self.target_idx += 1;
        }
    }

    fn step_byte(&mut self, byte: u8, single_byte: bool, max_target: u64) -> bool {
        self.resolve_at(1);
        if self.target_idx >= self.targets.len() || self.offset >= max_target {
            self.offset += 1;
            return false;
        }
        if byte == b'\n' {
            self.line += 1;
            self.col = 1;
        } else if single_byte || (byte & 0xC0) != 0x80 {
            self.col += 1;
        }
        self.offset += 1;
        true
    }

    fn step_utf16_unit(&mut self, unit: u16, max_target: u64) -> bool {
        self.resolve_at(2);
        self.offset += 2;
        if self.target_idx >= self.targets.len() || self.offset > max_target {
            return false;
        }
        if unit == 0x000A {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        true
    }
}

fn resolve_flat_line_cols_for_file(
    path: &Path,
    encoding_label: Option<&str>,
    targets: &[u64],
) -> HashMap<u64, (u64, u64)> {
    let Ok(mut file) = File::open(path) else {
        return HashMap::new();
    };
    let Ok(metadata) = file.metadata() else {
        return HashMap::new();
    };
    let file_len = metadata.len();
    let Some(max_target) = targets.iter().copied().filter(|&t| t <= file_len).max() else {
        return HashMap::new();
    };

    let (encoding, bom_len) =
        LineEncoding::from_label_and_file(encoding_label, &mut file, file_len);
    let bom_start = bom_len.min(file_len);
    if file.seek(SeekFrom::Start(bom_start)).is_err() {
        return HashMap::new();
    }

    let mut cursor = LineColCursor::new(targets, bom_start);
    let mut buf = vec![0u8; LINE_SCAN_CHUNK_BYTES].into_boxed_slice();

    match encoding {
        LineEncoding::ByteUtf8 | LineEncoding::SingleByte => {
            let single_byte = encoding == LineEncoding::SingleByte;
            while cursor.target_idx < targets.len() && cursor.offset <= max_target {
                let remaining = usize::try_from(max_target - cursor.offset + 1)
                    .unwrap_or(LINE_SCAN_CHUNK_BYTES)
                    .min(LINE_SCAN_CHUNK_BYTES);
                let Ok(n) = file.read(&mut buf[..remaining]) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                for &b in &buf[..n] {
                    if !cursor.step_byte(b, single_byte, max_target) {
                        break;
                    }
                }
            }
        }
        LineEncoding::Utf16Le | LineEncoding::Utf16Be => {
            let big_endian = encoding == LineEncoding::Utf16Be;
            let mut carry: Option<u8> = None;
            while cursor.target_idx < targets.len() && cursor.offset <= max_target {
                let need_bytes = (max_target - cursor.offset)
                    .saturating_add(2)
                    .saturating_sub(u64::from(carry.is_some()));
                let to_read = usize::try_from(need_bytes)
                    .unwrap_or(LINE_SCAN_CHUNK_BYTES)
                    .min(LINE_SCAN_CHUNK_BYTES);
                if to_read == 0 {
                    break;
                }
                let Ok(n) = file.read(&mut buf[..to_read]) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let mut idx = 0usize;
                if let Some(prev) = carry.take() {
                    let unit = decode_utf16_unit(prev, buf[0], big_endian);
                    idx = 1;
                    if !cursor.step_utf16_unit(unit, max_target) {
                        break;
                    }
                }
                while idx + 1 < n {
                    let unit = decode_utf16_unit(buf[idx], buf[idx + 1], big_endian);
                    idx += 2;
                    if !cursor.step_utf16_unit(unit, max_target) {
                        break;
                    }
                }
                if idx < n && cursor.offset <= max_target {
                    carry = Some(buf[idx]);
                }
            }
        }
    }

    cursor.finish_eof();
    cursor.resolved
}

pub(crate) fn write_post_scan_sarif<W: Write>(
    store: &ScanStore,
    meta: &ScanMeta,
    writer: W,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let table = ManifestMetaTable::build(meta, options);
    let mut out = BufWriter::new(writer);

    write_sarif_stream_prefix(&mut out, &options.tool_version, table.sarif_rules())?;

    let mut has_results = false;

    for_each_affected_object_findings(store, |_row, summary, findings| {
        if findings.is_empty() {
            return Ok(());
        }
        let encoding = summary.and_then(|s| s.encoding.as_deref());

        let mut targets_by_uri: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        for finding in findings {
            let resolved = table.resolve(finding.detector_id, &finding.detector_key, options);
            let detector_key = if finding.detector_key.is_empty() {
                resolved.key
            } else {
                finding.detector_key.as_str()
            };
            if options.is_value_suppressed(
                &finding.value_hmac,
                (!detector_key.is_empty()).then_some(detector_key),
            ) {
                continue;
            }
            if let Some((start, _)) = extract_flat_file_range(&finding.locator) {
                targets_by_uri
                    .entry(&finding.locator.source_uri)
                    .or_default()
                    .push(start);
            }
        }
        let mut line_cols_by_uri: HashMap<&str, HashMap<u64, (u64, u64)>> =
            HashMap::with_capacity(targets_by_uri.len());
        for (uri, mut targets) in targets_by_uri {
            targets.sort_unstable();
            targets.dedup();
            if let Some(path) = parse_file_uri_to_path(uri) {
                let resolved_map = resolve_flat_line_cols_for_file(&path, encoding, &targets);
                if !resolved_map.is_empty() {
                    line_cols_by_uri.insert(uri, resolved_map);
                }
            }
        }

        for finding in findings {
            let resolved = table.resolve(finding.detector_id, &finding.detector_key, options);
            let detector_key = if finding.detector_key.is_empty() {
                resolved.key
            } else {
                finding.detector_key.as_str()
            };
            if options.is_value_suppressed(
                &finding.value_hmac,
                (!detector_key.is_empty()).then_some(detector_key),
            ) {
                continue;
            }
            if has_results {
                out.write_all(b",")?;
            }
            let (raw_val, reveal_status) =
                resolve_finding_raw_value(meta, encoding, detector_key, finding, options);
            let value_hmac_hex = options
                .include_value_hmac
                .then(|| format_hmac_hex(&finding.value_hmac));

            let mut location = locator_to_sarif_location(&finding.locator);
            if let Some((start, _)) = extract_flat_file_range(&finding.locator)
                && let Some(region) = location.physical_location.region.as_mut()
                && let Some(&(start_line, start_column)) = line_cols_by_uri
                    .get(finding.locator.source_uri.as_str())
                    .and_then(|m| m.get(&start))
            {
                region.start_line = Some(start_line);
                region.start_column = Some(start_column);
            }

            let msg_text = format!("{}: {}", resolved.name, finding.masked_preview);
            let sarif_result = SarifResult {
                rule_id: detector_key,
                level: severity_to_sarif_level(finding.severity),
                message: SarifMessage { text: &msg_text },
                locations: [location],
                properties: SarifResultProperties {
                    object_id: finding.object_id,
                    category: resolved.category,
                    jurisdiction: resolved.jurisdiction,
                    confidence_bp: finding.confidence_bp,
                    masked_preview: finding.masked_preview.as_str(),
                    sanitized_context: finding.sanitized_context.as_deref(),
                    raw_value: raw_val.as_deref().map(String::as_str),
                    reveal_status,
                    value_hmac: value_hmac_hex.as_deref(),
                },
            };
            serde_json::to_writer(&mut out, &sarif_result)?;
            has_results = true;
        }
        Ok(())
    })?;

    out.write_all(b"]}]}")?;
    out.flush()?;
    Ok(())
}
