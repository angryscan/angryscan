//! In-process `Extractor` plugin execution and C-ABI source/sink/child-stream trampolines.

use std::ffi::{c_char, c_void};
use std::mem::{MaybeUninit, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::Arc;

use ads_plugin::{
    ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_RESOURCE_LIMIT, ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE,
    ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE, ADS_EXTRACT_OUTCOME_COMPLETED,
    ADS_EXTRACT_OUTCOME_ESCALATE, ADS_EXTRACT_OUTCOME_SKIPPED,
    ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
    ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES, ADS_OK, ADS_READ_PLAN_FAST_SCAN, ADS_READ_PLAN_FULL,
    AdsChildStreamV1, AdsExtractContextV1_2, AdsExtractOutcomeV1_2, AdsExtractorCapabilitiesV1_2,
    AdsExtractorSinkV1, AdsExtractorSourceV1, AdsExtractorTierScoreV1, AdsHostApiV1,
    AdsLocatorSegmentV1, AdsLocatorSegmentV1_2, AdsMutableSliceV1, AdsOffsetMapV1_2,
    AdsPluginOpsV1, AdsProbeInfoV1, AdsRecordFieldV1, AdsRecordFieldV1_2, AdsSlice, PluginError,
    decode_locator_segment_v1_2,
};
use ads_types::LocatorSegment;
use serde::Deserialize;

use crate::types::{
    RuntimeChildStream, RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorCapabilities,
    RuntimeExtractorSink, RuntimeExtractorSource, RuntimeExtractorTierScore, RuntimeProbeInfo,
    RuntimeProbeMatch, RuntimeProgressInfo, RuntimeReadPlan, RuntimeRecordField,
    RuntimeResolvedLocatorText,
};

use super::codecs::{
    decode_locator_v1, decode_offset_map, decode_record_field_v1_2, decode_utf8_optional,
    decode_utf8_required, encode_locator_segment_v1_2, opt_str_ptr, slice_ptr, str_ptr,
};
use super::library::LoadedNativePlugin;

impl LoadedNativePlugin {
    /// Queries v1.2 `get_capabilities` on an `Extractor` plugin (`Ok(None)` for v1.1 plugins).
    #[allow(unsafe_code)]
    pub fn extractor_capabilities(
        &self,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        let AdsPluginOpsV1::Extractor(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        if ops.struct_size < ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE {
            return Ok(None);
        }
        let Some(get_caps) = ops.get_capabilities else {
            return Ok(None);
        };

        let mut raw = MaybeUninit::<AdsExtractorCapabilitiesV1_2>::zeroed();
        // SAFETY: Pre-populating `struct_size` before calling `get_capabilities`.
        unsafe {
            (*raw.as_mut_ptr()).struct_size = ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE;
        }
        // SAFETY: `raw` is a valid out-pointer for `get_capabilities`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            get_caps(self.state, raw.as_mut_ptr())
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("get_capabilities returned non-OK status"),
            });
        }
        // SAFETY: Plugin returned `ADS_OK` and initialized `raw`.
        let raw = unsafe { raw.assume_init() };
        if raw.struct_size < ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE {
            return Err(PluginError::InvalidStructSize {
                component: "ads_extractor_capabilities_v1_2_t",
                found: raw.struct_size,
                min: ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
            });
        }

        // SAFETY: Pointers remain valid for the lifetime of `self.state`.
        let format_name =
            unsafe { decode_utf8_required(raw.format_name_utf8, raw.format_name_len) }?;
        // SAFETY: Pointers remain valid for the lifetime of `self.state`.
        let supported_raw =
            unsafe { decode_utf8_optional(raw.supported_formats_utf8, raw.supported_formats_len) }?;
        let supported_formats = match supported_raw {
            Some(s) if !s.is_empty() => s
                .split(';')
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect(),
            _ => vec![format_name.clone()],
        };

        Ok(Some(RuntimeExtractorCapabilities {
            format_name,
            supported_formats,
            is_container: raw.is_container != 0,
            supports_fast_scan: raw.supports_fast_scan != 0,
            supports_structured_records: raw.supports_structured_records != 0,
            supports_random_access_striping: raw.supports_random_access_striping != 0,
            requires_random_access: raw.requires_random_access != 0,
            supports_reveal_resolve: raw.supports_reveal_resolve != 0,
            supports_ocr: false,
        }))
    }

    /// Invokes `probe` on an `Extractor` plugin.
    #[allow(unsafe_code)]
    pub fn probe(&self, info: &RuntimeProbeInfo) -> Result<RuntimeExtractorTierScore, PluginError> {
        let AdsPluginOpsV1::Extractor(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let probe_fn = ops.probe.ok_or(PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: String::from("extractor missing probe"),
        })?;

        let (tail_slice, has_tail) = match info.tail.as_deref() {
            Some(t) => (
                AdsSlice {
                    ptr: if t.is_empty() {
                        ptr::null()
                    } else {
                        t.as_ptr()
                    },
                    len: t.len(),
                },
                1u8,
            ),
            None => (
                AdsSlice {
                    ptr: ptr::null(),
                    len: 0,
                },
                0u8,
            ),
        };
        let (fn_ptr, fn_len) = opt_str_ptr(info.file_name.as_deref());
        let (ext_ptr, ext_len) = opt_str_ptr(info.extension.as_deref());
        let (mime_ptr, mime_len) = opt_str_ptr(info.mime_hint.as_deref());

        #[allow(clippy::cast_possible_truncation)]
        let raw_info = AdsProbeInfoV1 {
            struct_size: size_of::<AdsProbeInfoV1>() as u32,
            has_tail,
            has_total_len: u8::from(info.total_len.is_some()),
            reserved: [0; 2],
            head: AdsSlice {
                ptr: if info.head.is_empty() {
                    ptr::null()
                } else {
                    info.head.as_ptr()
                },
                len: info.head.len(),
            },
            tail: tail_slice,
            file_name_utf8: fn_ptr,
            file_name_len: fn_len,
            extension_utf8: ext_ptr,
            extension_len: ext_len,
            mime_hint_utf8: mime_ptr,
            mime_hint_len: mime_len,
            total_len: info.total_len.unwrap_or(0),
        };

        let mut out_score = AdsExtractorTierScoreV1 {
            supported: 0,
            probe_match: 0,
            confidence: 0,
            tier: 150,
            priority: 100,
            reserved: 0,
        };

        // SAFETY: `raw_info` and `out_score` are valid for the duration of `probe`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            probe_fn(self.state, &raw const raw_info, &raw mut out_score)
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("extractor probe returned non-OK status"),
            });
        }

        Ok(RuntimeExtractorTierScore {
            supported: out_score.supported != 0,
            probe_match: RuntimeProbeMatch::from_u8(out_score.probe_match),
            confidence: out_score.confidence,
            tier: out_score.tier,
            priority: out_score.priority,
        })
    }

    /// Invokes `extract_stream_v2` (falling back to v1.1 `extract_stream`) on an `Extractor` plugin.
    #[allow(unsafe_code, clippy::too_many_lines)]
    pub fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        let AdsPluginOpsV1::Extractor(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };

        let mut source_state = SourceCallbackState {
            source,
            last_error: None,
        };
        let mut sink_state = SinkCallbackState {
            sink,
            last_error: None,
        };
        let raw_source = build_c_source(&mut source_state);
        let raw_sink = build_c_sink(&mut sink_state);
        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.host_table);

        if ops.struct_size >= ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE
            && let Some(extract_v2) = ops.extract_stream_v2
        {
            let (read_plan_kind, seed, num_windows, window_size) = match ctx.read_plan {
                RuntimeReadPlan::Full => (ADS_READ_PLAN_FULL, 0, 0, 0),
                RuntimeReadPlan::FastScan {
                    seed,
                    num_windows,
                    window_size,
                } => (ADS_READ_PLAN_FAST_SCAN, seed, num_windows, window_size),
            };
            let (fn_ptr, fn_len) = opt_str_ptr(ctx.file_name.as_deref());
            let (ext_ptr, ext_len) = opt_str_ptr(ctx.extension.as_deref());
            let (mime_ptr, mime_len) = opt_str_ptr(ctx.mime_hint.as_deref());

            let raw_ctx = AdsExtractContextV1_2 {
                struct_size: ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE,
                read_plan_kind,
                fast_scan_seed: seed,
                fast_scan_num_windows: num_windows,
                fast_scan_window_size: window_size,
                max_depth: ctx.limits.max_depth,
                current_depth: ctx.limits.current_depth,
                max_entries: ctx.limits.max_entries,
                max_expanded_bytes: ctx.limits.max_expanded_bytes,
                min_ratio_check_bytes: ctx.limits.min_ratio_check_bytes,
                max_expansion_ratio: ctx.limits.max_expansion_ratio,
                max_cpu_threads: ctx.max_cpu_threads,
                flags: if ctx.ocr_available {
                    ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE
                } else {
                    0
                },
                file_name_utf8: fn_ptr,
                file_name_len: fn_len,
                extension_utf8: ext_ptr,
                extension_len: ext_len,
                mime_hint_utf8: mime_ptr,
                mime_hint_len: mime_len,
            };

            let mut out_outcome = MaybeUninit::<AdsExtractOutcomeV1_2>::zeroed();
            // SAFETY: Pre-populating `struct_size` before calling `extract_stream_v2`.
            unsafe {
                (*out_outcome.as_mut_ptr()).struct_size = ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE;
            }
            // SAFETY: All pointers remain valid for the duration of `extract_stream_v2`.
            let status = catch_unwind(AssertUnwindSafe(|| unsafe {
                extract_v2(
                    self.state,
                    host_ptr,
                    &raw const raw_source,
                    &raw const raw_ctx,
                    &raw const raw_sink,
                    out_outcome.as_mut_ptr(),
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);

            if status != ADS_OK {
                if let Some(err) = sink_state
                    .last_error
                    .take()
                    .or(source_state.last_error.take())
                {
                    return Err(err);
                }
                return Err(PluginError::PluginInvocationFailed {
                    status,
                    message: String::from("extract_stream_v2 returned non-OK status"),
                });
            }

            // SAFETY: Plugin returned `ADS_OK` and initialized `out_outcome`.
            let outcome = unsafe { out_outcome.assume_init() };
            return decode_extract_outcome(&outcome);
        }

        let extract_v1 = ops
            .extract_stream
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("extractor missing extract_stream"),
            })?;
        // SAFETY: All pointers remain valid for the duration of `extract_stream`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            extract_v1(
                self.state,
                host_ptr,
                &raw const raw_source,
                &raw const raw_sink,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        if status != ADS_OK {
            if let Some(err) = sink_state
                .last_error
                .take()
                .or(source_state.last_error.take())
            {
                return Err(err);
            }
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("extract_stream returned non-OK status"),
            });
        }
        Ok(RuntimeExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }

    /// Invokes v1.2 `resolve_locator_text` for Reveal without exposing keys or detector catalog.
    #[allow(unsafe_code)]
    pub fn resolve_locator_text(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        let AdsPluginOpsV1::Extractor(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        if ops.struct_size < ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE {
            return Ok(None);
        }
        let Some(resolve_fn) = ops.resolve_locator_text else {
            return Ok(None);
        };

        let mut source_state = SourceCallbackState {
            source,
            last_error: None,
        };
        let raw_source = build_c_source(&mut source_state);
        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.host_table);
        let raw_segments: Vec<AdsLocatorSegmentV1_2> =
            segments.iter().map(encode_locator_segment_v1_2).collect();
        let segs_ptr = slice_ptr(&raw_segments);

        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut out_slice = AdsMutableSliceV1 {
                ptr: buf.as_mut_ptr(),
                cap: buf.len(),
                len: 0,
            };
            // SAFETY: All pointers remain valid for the duration of `resolve_locator_text`.
            let status = catch_unwind(AssertUnwindSafe(|| unsafe {
                resolve_fn(
                    self.state,
                    host_ptr,
                    &raw const raw_source,
                    segs_ptr,
                    raw_segments.len(),
                    &raw mut out_slice,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);

            if status == ADS_ERR_BUFFER_TOO_SMALL {
                if out_slice.len > ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES || out_slice.len <= buf.len()
                {
                    return Err(PluginError::PluginInvocationFailed {
                        status,
                        message: format!(
                            "resolve_locator_text requested invalid buffer size {}",
                            out_slice.len
                        ),
                    });
                }
                buf.resize(out_slice.len, 0);
                continue;
            }
            if status != ADS_OK {
                if let Some(err) = source_state.last_error.take() {
                    return Err(err);
                }
                return Err(PluginError::PluginInvocationFailed {
                    status,
                    message: String::from("resolve_locator_text returned non-OK status"),
                });
            }
            if out_slice.len == 0 {
                return Ok(None);
            }
            if out_slice.len > buf.len() || out_slice.len > ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES {
                return Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_RESOURCE_LIMIT,
                    message: format!("resolve_locator_text output {} exceeds cap", out_slice.len),
                });
            }

            let parsed: RawResolvedJson =
                serde_json::from_slice(&buf[..out_slice.len]).map_err(|err| {
                    PluginError::PluginInvocationFailed {
                        status: ADS_ERR_INVALID_ARGUMENT,
                        message: format!("invalid resolve_locator_text JSON: {err}"),
                    }
                })?;
            return Ok(Some(RuntimeResolvedLocatorText {
                text: parsed.text,
                format: parsed.format,
                schema: parsed.schema,
                table: parsed.table,
                row_locator: parsed.row_locator,
                column_name: parsed.column_name,
                header_line: parsed.header_line,
            }));
        }
    }

    /// Invokes v1.2 `resolve_archive_entry` to stream a single archive entry into `child_stream`.
    #[allow(unsafe_code)]
    pub fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
    ) -> Result<(), PluginError> {
        let AdsPluginOpsV1::Extractor(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        if ops.struct_size < ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("extractor does not implement v1.2 resolve_archive_entry"),
            });
        }
        let resolve_fn = ops
            .resolve_archive_entry
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("extractor resolve_archive_entry is NULL"),
            })?;

        let mut source_state = SourceCallbackState {
            source,
            last_error: None,
        };
        let raw_source = build_c_source(&mut source_state);
        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.host_table);
        let child_box = Box::into_raw(Box::new(ChildStreamBox {
            inner: Some(child_stream),
        }));
        let raw_child = build_c_child_stream(child_box);
        let (entry_ptr, entry_len) = str_ptr(entry_path);

        // SAFETY: All pointers remain valid for `resolve_archive_entry`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            resolve_fn(
                self.state,
                host_ptr,
                &raw const raw_source,
                entry_ptr,
                entry_len,
                &raw const raw_child,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        // Ensure `ChildStreamBox` is reclaimed if plugin neither called `finish` nor `abort`.
        // SAFETY: `child_box` is freed by `finish`/`abort` ONLY when `inner` is taken; wait —
        // to avoid double-free, `finish`/`abort` only `take()` `inner` and NEVER drop the box
        // for `resolve_archive_entry`, OR we use a non-owning wrapper!
        // Here `build_c_child_stream` for `resolve_archive_entry` uses `non_owning` trampolines
        // so we unconditionally reclaim `child_box` right here.
        let mut boxed = unsafe { Box::from_raw(child_box) };
        if let Some(unfinished) = boxed.inner.take() {
            unfinished.abort();
        }

        if status != ADS_OK {
            if let Some(err) = source_state.last_error.take() {
                return Err(err);
            }
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("resolve_archive_entry returned non-OK status"),
            });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Internal FFI trampolines & helpers
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RawResolvedJson {
    text: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    table: Option<String>,
    #[serde(default)]
    row_locator: Option<String>,
    #[serde(default)]
    column_name: Option<String>,
    #[serde(default)]
    header_line: Option<String>,
}

struct SourceCallbackState<'a> {
    source: &'a mut dyn RuntimeExtractorSource,
    last_error: Option<PluginError>,
}

struct SinkCallbackState<'a, 'b> {
    sink: &'a mut dyn RuntimeExtractorSink<'b>,
    last_error: Option<PluginError>,
}

struct ChildStreamBox<'a> {
    inner: Option<Box<dyn RuntimeChildStream + 'a>>,
}

#[allow(unsafe_code)]
fn decode_extract_outcome(
    outcome: &AdsExtractOutcomeV1_2,
) -> Result<RuntimeExtractOutcome, PluginError> {
    if outcome.struct_size < ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE {
        return Err(PluginError::InvalidStructSize {
            component: "ads_extract_outcome_v1_2_t",
            found: outcome.struct_size,
            min: ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE,
        });
    }
    match outcome.kind {
        ADS_EXTRACT_OUTCOME_COMPLETED => {
            // SAFETY: Pointers valid until next plugin call on this thread.
            let encoding =
                unsafe { decode_utf8_optional(outcome.encoding_utf8, outcome.encoding_len) }?;
            // SAFETY: Pointers valid until next plugin call on this thread.
            let detected_format = unsafe {
                decode_utf8_optional(outcome.detected_format_utf8, outcome.detected_format_len)
            }?;
            Ok(RuntimeExtractOutcome::Completed {
                estimated: outcome.estimated != 0,
                encoding,
                detected_format,
            })
        }
        ADS_EXTRACT_OUTCOME_SKIPPED => Ok(RuntimeExtractOutcome::Skipped {
            reason_code: outcome.skip_reason_code,
        }),
        ADS_EXTRACT_OUTCOME_ESCALATE => {
            // SAFETY: Pointers valid until next plugin call on this thread.
            let detail = unsafe { decode_utf8_optional(outcome.detail_utf8, outcome.detail_len) }?
                .unwrap_or_default();
            Ok(RuntimeExtractOutcome::Escalate {
                reason_code: outcome.escalate_reason_code,
                detail,
            })
        }
        other => Err(PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: format!("unknown extract outcome kind {other}"),
        }),
    }
}

fn build_c_source(state: &mut SourceCallbackState<'_>) -> AdsExtractorSourceV1 {
    let total = state.source.total_len();
    #[allow(clippy::cast_possible_truncation)]
    AdsExtractorSourceV1 {
        struct_size: size_of::<AdsExtractorSourceV1>() as u32,
        has_total_len: u8::from(total.is_some()),
        is_random_access: u8::from(state.source.is_random_access()),
        reserved: [0; 2],
        source_ctx: ptr::from_mut(state).cast::<c_void>(),
        total_len: total.unwrap_or(0),
        read: Some(source_read_cb),
        read_at: Some(source_read_at_cb),
    }
}

fn build_c_sink(state: &mut SinkCallbackState<'_, '_>) -> AdsExtractorSinkV1 {
    AdsExtractorSinkV1 {
        struct_size: ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
        reserved: 0,
        sink_ctx: ptr::from_mut(state).cast::<c_void>(),
        emit_chunk: Some(sink_emit_chunk_v1_cb),
        push_locator: Some(sink_push_locator_v1_cb),
        pop_locator: Some(sink_pop_locator_cb),
        open_child_stream: Some(sink_open_child_v1_cb),
        emit_record_batch: Some(sink_emit_record_batch_v1_cb),
        escalate: Some(sink_escalate_cb),
        check_cancelled: Some(sink_check_cancelled_cb),
        emit_chunk_v2: Some(sink_emit_chunk_v2_cb),
        push_locator_v2: Some(sink_push_locator_v2_cb),
        open_child_stream_v2: Some(sink_open_child_v2_cb),
        emit_record_batch_v2: Some(sink_emit_record_batch_v2_cb),
        emit_progress: Some(sink_emit_progress_cb),
        skip: Some(sink_skip_cb),
    }
}

fn build_c_child_stream(child_box: *mut ChildStreamBox<'_>) -> AdsChildStreamV1 {
    #[allow(clippy::cast_possible_truncation)]
    AdsChildStreamV1 {
        struct_size: size_of::<AdsChildStreamV1>() as u32,
        reserved: 0,
        child_ctx: child_box.cast::<c_void>(),
        write: Some(child_write_non_owning_cb),
        finish: Some(child_finish_non_owning_cb),
        abort: Some(child_abort_non_owning_cb),
    }
}

fn build_owning_c_child_stream<'a>(child: Box<dyn RuntimeChildStream + 'a>) -> AdsChildStreamV1 {
    let raw = Box::into_raw(Box::new(ChildStreamBox { inner: Some(child) }));
    #[allow(clippy::cast_possible_truncation)]
    AdsChildStreamV1 {
        struct_size: size_of::<AdsChildStreamV1>() as u32,
        reserved: 0,
        child_ctx: raw.cast::<c_void>(),
        write: Some(child_write_non_owning_cb),
        finish: Some(child_finish_owning_cb),
        abort: Some(child_abort_owning_cb),
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn source_read_cb(
    source_ctx: *mut c_void,
    out_buf: *mut u8,
    max_bytes: usize,
    out_read: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if source_ctx.is_null() || out_read.is_null() || (max_bytes > 0 && out_buf.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `source_ctx` points to live `SourceCallbackState` on host stack.
        let state = unsafe { &mut *source_ctx.cast::<SourceCallbackState<'_>>() };
        let buf = if max_bytes == 0 {
            &mut [][..]
        } else {
            // SAFETY: Plugin guarantees `[out_buf, out_buf + max_bytes)` is writable.
            unsafe { slice::from_raw_parts_mut(out_buf, max_bytes) }
        };
        match state.source.read(buf) {
            Ok(n) => {
                // SAFETY: `out_read` is non-null writable pointer.
                unsafe { *out_read = n };
                ADS_OK
            }
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn source_read_at_cb(
    source_ctx: *mut c_void,
    offset: u64,
    out_buf: *mut u8,
    max_bytes: usize,
    out_read: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if source_ctx.is_null() || out_read.is_null() || (max_bytes > 0 && out_buf.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `source_ctx` points to live `SourceCallbackState` on host stack.
        let state = unsafe { &mut *source_ctx.cast::<SourceCallbackState<'_>>() };
        let buf = if max_bytes == 0 {
            &mut [][..]
        } else {
            // SAFETY: Plugin guarantees `[out_buf, out_buf + max_bytes)` is writable.
            unsafe { slice::from_raw_parts_mut(out_buf, max_bytes) }
        };
        match state.source.read_at(offset, buf) {
            Ok(n) => {
                // SAFETY: `out_read` is non-null writable pointer.
                unsafe { *out_read = n };
                ADS_OK
            }
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_emit_chunk_v1_cb(
    sink_ctx: *mut c_void,
    utf8_ptr: *const u8,
    utf8_len: usize,
    base_offset: u64,
    has_base_offset: u8,
    encoding_utf8: *const c_char,
    encoding_len: usize,
) -> i32 {
    // SAFETY: Forwards to v2 callback with `offset_map = NULL`.
    unsafe {
        sink_emit_chunk_v2_cb(
            sink_ctx,
            utf8_ptr,
            utf8_len,
            base_offset,
            has_base_offset,
            encoding_utf8,
            encoding_len,
            ptr::null(),
        )
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_emit_chunk_v2_cb(
    sink_ctx: *mut c_void,
    utf8_ptr: *const u8,
    utf8_len: usize,
    base_offset: u64,
    has_base_offset: u8,
    encoding_utf8: *const c_char,
    encoding_len: usize,
    offset_map: *const AdsOffsetMapV1_2,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || (utf8_len > 0 && utf8_ptr.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        let bytes = if utf8_len == 0 {
            &[][..]
        } else {
            // SAFETY: Plugin guarantees `[utf8_ptr, utf8_ptr + utf8_len)` is readable.
            unsafe { slice::from_raw_parts(utf8_ptr, utf8_len) }
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Plugin guarantees `encoding_utf8` is readable if non-null.
        let Ok(encoding) = (unsafe { decode_utf8_optional(encoding_utf8, encoding_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Plugin guarantees `offset_map` is readable if non-null.
        let omap = match unsafe { decode_offset_map(offset_map) } {
            Ok(m) => m,
            Err(rc) => return rc,
        };
        match state.sink.emit_chunk(
            text,
            (has_base_offset != 0).then_some(base_offset),
            encoding.as_deref(),
            omap.as_ref(),
        ) {
            Ok(()) => ADS_OK,
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_push_locator_v1_cb(
    sink_ctx: *mut c_void,
    segment: *const AdsLocatorSegmentV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || segment.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` and `segment` are valid for the callback.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        // SAFETY: `segment` is non-null readable.
        let seg = match unsafe { decode_locator_v1(&*segment) } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        match state.sink.push_locator(seg) {
            Ok(()) => ADS_OK,
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_push_locator_v2_cb(
    sink_ctx: *mut c_void,
    segment: *const AdsLocatorSegmentV1_2,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || segment.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` and `segment` are valid for the callback.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        // SAFETY: `segment` is non-null readable.
        let seg = match unsafe { decode_locator_segment_v1_2(&*segment) } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        match state.sink.push_locator(seg) {
            Ok(()) => ADS_OK,
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_pop_locator_cb(sink_ctx: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        state.sink.pop_locator();
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_open_child_v1_cb(
    sink_ctx: *mut c_void,
    entry_path_utf8: *const c_char,
    entry_path_len: usize,
    known_len: u64,
    has_known_len: u8,
    locator: *const AdsLocatorSegmentV1,
    out_child: *mut AdsChildStreamV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || out_child.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        // SAFETY: String pointer valid for callback.
        let Ok(entry_path) = (unsafe { decode_utf8_required(entry_path_utf8, entry_path_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        let loc = if locator.is_null() {
            None
        } else {
            // SAFETY: Non-null `locator` readable for callback.
            match unsafe { decode_locator_v1(&*locator) } {
                Ok(s) => Some(s),
                Err(rc) => return rc,
            }
        };
        match state.sink.open_child_stream(
            &entry_path,
            (has_known_len != 0).then_some(known_len),
            loc,
            None,
        ) {
            Ok(child) => {
                // SAFETY: `out_child` is non-null writable.
                unsafe { *out_child = build_owning_c_child_stream(child) };
                ADS_OK
            }
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_open_child_v2_cb(
    sink_ctx: *mut c_void,
    entry_path_utf8: *const c_char,
    entry_path_len: usize,
    known_len: u64,
    has_known_len: u8,
    locator: *const AdsLocatorSegmentV1_2,
    mime_hint_utf8: *const c_char,
    mime_hint_len: usize,
    out_child: *mut AdsChildStreamV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || out_child.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        // SAFETY: String pointer valid for callback.
        let Ok(entry_path) = (unsafe { decode_utf8_required(entry_path_utf8, entry_path_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Optional MIME hint pointer valid for callback.
        let Ok(mime_hint) = (unsafe { decode_utf8_optional(mime_hint_utf8, mime_hint_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        let loc = if locator.is_null() {
            None
        } else {
            // SAFETY: Non-null `locator` readable for callback.
            match unsafe { decode_locator_segment_v1_2(&*locator) } {
                Ok(s) => Some(s),
                Err(rc) => return rc,
            }
        };
        match state.sink.open_child_stream(
            &entry_path,
            (has_known_len != 0).then_some(known_len),
            loc,
            mime_hint.as_deref(),
        ) {
            Ok(child) => {
                // SAFETY: `out_child` is non-null writable.
                unsafe { *out_child = build_owning_c_child_stream(child) };
                ADS_OK
            }
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_emit_record_batch_v1_cb(
    sink_ctx: *mut c_void,
    fields: *const AdsRecordFieldV1,
    field_count: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || (field_count > 0 && fields.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        let raw_fields = if field_count == 0 {
            &[][..]
        } else {
            // SAFETY: Plugin guarantees `[fields, fields + field_count)` is readable.
            unsafe { slice::from_raw_parts(fields, field_count) }
        };
        let mut parsed = Vec::with_capacity(raw_fields.len());
        for f in raw_fields {
            // SAFETY: Field strings valid for callback.
            let Ok(name) = (unsafe { decode_utf8_required(f.name_utf8, f.name_len) }) else {
                return ADS_ERR_INVALID_ARGUMENT;
            };
            // SAFETY: Field strings valid for callback.
            let Ok(value) = (unsafe { decode_utf8_required(f.value_utf8, f.value_len) }) else {
                return ADS_ERR_INVALID_ARGUMENT;
            };
            let mut segs = Vec::with_capacity(f.locator_segment_count);
            if f.locator_segment_count > 0 {
                if f.locator_segments.is_null() {
                    return ADS_ERR_INVALID_ARGUMENT;
                }
                // SAFETY: Segment array valid for callback.
                let raw_segs =
                    unsafe { slice::from_raw_parts(f.locator_segments, f.locator_segment_count) };
                for s in raw_segs {
                    // SAFETY: Segment valid for callback.
                    match unsafe { decode_locator_v1(s) } {
                        Ok(dec) => segs.push(dec),
                        Err(rc) => return rc,
                    }
                }
            }
            parsed.push(RuntimeRecordField {
                name,
                value,
                locator_segments: segs,
                offset_map: None,
            });
        }
        match state.sink.emit_record_batch(&parsed) {
            Ok(()) => ADS_OK,
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_emit_record_batch_v2_cb(
    sink_ctx: *mut c_void,
    fields: *const AdsRecordFieldV1_2,
    field_count: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || (field_count > 0 && fields.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        let raw_fields = if field_count == 0 {
            &[][..]
        } else {
            // SAFETY: Plugin guarantees `[fields, fields + field_count)` is readable.
            unsafe { slice::from_raw_parts(fields, field_count) }
        };
        let mut parsed = Vec::with_capacity(raw_fields.len());
        for f in raw_fields {
            // SAFETY: Field pointers are valid for the duration of `emit_record_batch_v2`.
            match unsafe { decode_record_field_v1_2(f) } {
                Ok(field) => parsed.push(field),
                Err(rc) => return rc,
            }
        }
        match state.sink.emit_record_batch(&parsed) {
            Ok(()) => ADS_OK,
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_emit_progress_cb(
    sink_ctx: *mut c_void,
    scanned_bytes_delta: u64,
    structural_unit_utf8: *const c_char,
    structural_unit_len: usize,
    current: u64,
    has_total: u8,
    total: u64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        // SAFETY: Optional string valid for callback.
        let Ok(unit) = (unsafe { decode_utf8_optional(structural_unit_utf8, structural_unit_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        let info = RuntimeProgressInfo {
            scanned_bytes_delta,
            structural_unit: unit,
            current,
            total: (has_total != 0).then_some(total),
        };
        match state.sink.emit_progress(&info) {
            Ok(()) => ADS_OK,
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_escalate_cb(
    sink_ctx: *mut c_void,
    reason_code: u32,
    detail_utf8: *const c_char,
    detail_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        // SAFETY: Optional detail string valid for callback.
        let Ok(detail) = (unsafe { decode_utf8_optional(detail_utf8, detail_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        match state
            .sink
            .escalate(reason_code, detail.as_deref().unwrap_or(""))
        {
            Ok(()) => ADS_OK,
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_skip_cb(sink_ctx: *mut c_void, reason_code: u32) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &mut *sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        match state.sink.skip(reason_code) {
            Ok(()) => ADS_OK,
            Err(err) => {
                state.last_error = Some(err);
                ADS_ERR_RESOURCE_LIMIT
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn sink_check_cancelled_cb(sink_ctx: *mut c_void) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return 0;
        }
        // SAFETY: `sink_ctx` points to live `SinkCallbackState`.
        let state = unsafe { &*sink_ctx.cast::<SinkCallbackState<'_, '_>>() };
        u8::from(state.sink.is_cancelled())
    }))
    .unwrap_or(1)
}

#[allow(unsafe_code)]
unsafe extern "C" fn child_write_non_owning_cb(
    child_ctx: *mut c_void,
    ptr: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if child_ctx.is_null() || (len > 0 && ptr.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `child_ctx` points to live `ChildStreamBox`.
        let boxed = unsafe { &mut *child_ctx.cast::<ChildStreamBox<'_>>() };
        let Some(inner) = boxed.inner.as_mut() else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        let bytes = if len == 0 {
            &[][..]
        } else {
            // SAFETY: Plugin guarantees `[ptr, ptr + len)` is readable.
            unsafe { slice::from_raw_parts(ptr, len) }
        };
        if inner.write(bytes).is_ok() {
            ADS_OK
        } else {
            ADS_ERR_RESOURCE_LIMIT
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn child_finish_non_owning_cb(child_ctx: *mut c_void) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if child_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `child_ctx` points to live `ChildStreamBox` reclaimed by caller.
        let boxed = unsafe { &mut *child_ctx.cast::<ChildStreamBox<'_>>() };
        let Some(inner) = boxed.inner.take() else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        if inner.finish().is_ok() {
            ADS_OK
        } else {
            ADS_ERR_RESOURCE_LIMIT
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn child_abort_non_owning_cb(child_ctx: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if child_ctx.is_null() {
            return;
        }
        // SAFETY: `child_ctx` points to live `ChildStreamBox` reclaimed by caller.
        let boxed = unsafe { &mut *child_ctx.cast::<ChildStreamBox<'_>>() };
        if let Some(inner) = boxed.inner.take() {
            inner.abort();
        }
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn child_finish_owning_cb(child_ctx: *mut c_void) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if child_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `child_ctx` was created via `Box::into_raw` in `build_owning_c_child_stream`
        // and is consumed once here.
        let mut boxed = unsafe { Box::from_raw(child_ctx.cast::<ChildStreamBox<'_>>()) };
        let Some(inner) = boxed.inner.take() else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        if inner.finish().is_ok() {
            ADS_OK
        } else {
            ADS_ERR_RESOURCE_LIMIT
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn child_abort_owning_cb(child_ctx: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if child_ctx.is_null() {
            return;
        }
        // SAFETY: `child_ctx` was created via `Box::into_raw` in `build_owning_c_child_stream`
        // and is consumed once here.
        let mut boxed = unsafe { Box::from_raw(child_ctx.cast::<ChildStreamBox<'_>>()) };
        if let Some(inner) = boxed.inner.take() {
            inner.abort();
        }
    }));
}
