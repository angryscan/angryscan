//! In-process native `ADS_ABI_V1` (v1.1–v1.4) loader backed by `libloading` with strict RAII
//! teardown (`shutdown(state)` executes strictly before `dlclose`).

use std::cell::Cell;
use std::ffi::{CStr, c_char, c_void};
use std::fmt;
use std::io::Read;
use std::marker::PhantomData;
use std::mem::{MaybeUninit, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::slice;
use std::sync::Arc;

use ads_detect::DetectError;
use ads_extract::OwnedRecordField;
use ads_flow::{DiscoveredObject, DiscoveryEvent};
use ads_mem::MemoryGovernor;
use ads_pattern::PatternScratch;
use ads_plugin::{
    ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE, ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE, ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE, ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE,
    ADS_ENGINE_OPS_V1_3_STRUCT_SIZE, ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE,
    ADS_ENGINE_RULE_STATUS_END_ONLY, ADS_ENGINE_RULE_STATUS_REJECTED,
    ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST, ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_CANCELLED,
    ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_IO,
    ADS_ERR_RESOURCE_LIMIT, ADS_ERR_UNSUPPORTED, ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE,
    ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE, ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE,
    ADS_EXPORT_SINK_V1_2_STRUCT_SIZE, ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE,
    ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE, ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE,
    ADS_EXTRACT_OUTCOME_COMPLETED, ADS_EXTRACT_OUTCOME_ESCALATE, ADS_EXTRACT_OUTCOME_SKIPPED,
    ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
    ADS_LOCATOR_ARCHIVE_ENTRY, ADS_LOCATOR_DB_CELL, ADS_LOCATOR_DB_RECORD,
    ADS_LOCATOR_DOCUMENT_PAGE, ADS_LOCATOR_FILE_BYTE_RANGE, ADS_LOCATOR_JSON_PATH,
    ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE, ADS_LOCATOR_SPREADSHEET_CELL,
    ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES, ADS_OFFSET_MAP_IDENTITY, ADS_OFFSET_MAP_RUNS,
    ADS_OFFSET_MAP_V1_2_STRUCT_SIZE, ADS_OK, ADS_READ_PLAN_FAST_SCAN, ADS_READ_PLAN_FULL,
    ADS_RECORD_FIELD_V1_2_STRUCT_SIZE, ADS_RECORD_ROW_V1_4_STRUCT_SIZE, ADS_SPAN_SIGNAL_BOOST_ONLY,
    AdsChildStreamV1, AdsChunkInputV1, AdsConnectorCapabilitiesV1_4, AdsConnectorDiscoverCtxV1_4,
    AdsConnectorObjectMetaV1_4, AdsConnectorOpenOptsV1_4, AdsConnectorOpsV1,
    AdsConnectorWriteReqV1_4, AdsConnectorWriteResultV1_4, AdsDiscoverCallbacksV1,
    AdsDiscoveredObjectV1, AdsEngineMatchV1, AdsEngineOpsV1, AdsEngineProgramInfoV1,
    AdsExportDistinctV1, AdsExportDistinctV1_2, AdsExportFindingV1, AdsExportFindingV1_2,
    AdsExportObjectV1, AdsExportObjectV1_2, AdsExportSinkV1, AdsExporterOpsV1,
    AdsExtractContextV1_2, AdsExtractOutcomeV1_2, AdsExtractorCapabilitiesV1_2, AdsExtractorSinkV1,
    AdsExtractorSourceV1, AdsExtractorTierScoreV1, AdsHostApi, AdsHostApiV1, AdsLocatorSegmentV1,
    AdsLocatorSegmentV1_2, AdsMutableSliceV1, AdsOffsetMapV1_2, AdsPluginDescriptorV1,
    AdsPluginEntryV1Fn, AdsPluginOpsV1, AdsProbeInfoV1, AdsRecordFieldV1, AdsRecordFieldV1_2,
    AdsRecordRowV1_4, AdsSlice, AdsSpanFindingV1, NativeTrustOrigin, PluginError, PluginKind,
    decode_locator_segment_v1_2, validate_connector_ops_for_capabilities,
    validate_plugin_descriptor_v1_4,
};
use ads_sink::ErrorKind;
use ads_types::{LocatorSegment, MAX_DETECTORS, ReadPlan, SourceFingerprint};
use ads_validate::Verdict;
use libloading::Library;
use serde::Deserialize;

use crate::adapters::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpError,
    ConnectorOpenOptions, ConnectorRecordBatch, ConnectorRuntimeBackend, ConnectorRuntimeHandle,
    ConnectorWriteRequest, ConnectorWriteResult, convert_offset_map, map_skip_reason,
};

use crate::types::{
    RuntimeChildStream, RuntimeChunkInput, RuntimeExportDistinct, RuntimeExportFinding,
    RuntimeExportObject, RuntimeExportSink, RuntimeExtractContext, RuntimeExtractOutcome,
    RuntimeExtractorCapabilities, RuntimeExtractorSink, RuntimeExtractorSource,
    RuntimeExtractorTierScore, RuntimeOffsetMap, RuntimeOffsetRun, RuntimeProbeInfo,
    RuntimeProbeMatch, RuntimeProgressInfo, RuntimeReadPlan, RuntimeRecordField,
    RuntimeResolvedLocatorText, RuntimeSpanFinding,
};
use crate::verify::VerifiedInstalledModule;

/// Entrypoint facade for loading native `ADS_ABI_V1` plugins in-process.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeInProcessRuntime;

impl NativeInProcessRuntime {
    /// Loads a runtime-verified installed module in-process via `libloading`.
    pub fn load_verified(
        verified: &VerifiedInstalledModule,
        cfg_json: &[u8],
        governor: Arc<MemoryGovernor>,
    ) -> Result<LoadedNativePlugin, PluginError> {
        Self::load_from_path(
            &verified.artifact_path,
            &verified.module_dir,
            verified.module.kind,
            cfg_json,
            governor,
        )
    }

    /// Loads a native `cdylib` from `library_path` with `module_dir` passed via `AdsHostApiV1`.
    #[allow(unsafe_code)]
    pub fn load_from_path(
        library_path: &Path,
        module_dir: &Path,
        expected_kind: PluginKind,
        cfg_json: &[u8],
        governor: Arc<MemoryGovernor>,
    ) -> Result<LoadedNativePlugin, PluginError> {
        let module_dir_utf8 = module_dir
            .to_str()
            .ok_or_else(|| PluginError::PluginInitFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: format!("module_dir is not valid UTF-8: {}", module_dir.display()),
            })?;

        let host = AdsHostApi::for_kind(governor, expected_kind).with_module_dir(module_dir_utf8);
        #[allow(clippy::arc_with_non_send_sync)]
        let host_table = Arc::new(host.v1_table());
        let host_table_ptr: *const AdsHostApiV1 = Arc::as_ptr(&host_table);

        // SAFETY: `library_path` points to a native shared library verified by the caller.
        let library =
            unsafe { Library::new(library_path) }.map_err(|err| PluginError::PluginInitFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: format!("failed to load library '{}': {err}", library_path.display()),
            })?;
        let library = Arc::new(library);

        // SAFETY: Resolving standard `ads_plugin_entry_v1` C-ABI entrypoint symbol.
        let entry: AdsPluginEntryV1Fn = unsafe {
            *library
                .get::<AdsPluginEntryV1Fn>(b"ads_plugin_entry_v1\0")
                .map_err(|err| PluginError::PluginInitFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: format!("missing symbol ads_plugin_entry_v1: {err}"),
                })?
        };

        let mut desc = AdsPluginDescriptorV1::pre_populated();
        // SAFETY: `host_table_ptr` and `&mut desc` are valid for the duration of the call.
        let entry_status = catch_unwind(AssertUnwindSafe(|| unsafe {
            entry(host_table_ptr, &raw mut desc)
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        if entry_status != ADS_OK {
            return Err(PluginError::PluginInitFailed {
                status: entry_status,
                message: String::from("ads_plugin_entry_v1 returned non-OK status"),
            });
        }

        // SAFETY: `desc.ops` was populated by the loaded library and remains live while `library` is held.
        let ops = unsafe { validate_plugin_descriptor_v1_4(&desc, expected_kind)? };
        let plugin_id = read_optional_cstr(desc.id_utf8);
        let plugin_version = read_optional_cstr(desc.version_utf8);

        if expected_kind == PluginKind::Engine
            && let AdsPluginOpsV1::Engine(engine_ops) = ops
            && (engine_ops.struct_size < ADS_ENGINE_OPS_V1_3_STRUCT_SIZE
                || engine_ops.probe_platform.is_none()
                || engine_ops.get_program_info.is_none())
        {
            return Err(PluginError::EngineAbiTooOld {
                plugin_id: plugin_id.unwrap_or_else(|| String::from("unknown")),
                found_struct_size: engine_ops.struct_size,
                required_struct_size: ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
            });
        }

        let mut state: *mut c_void = ptr::null_mut();
        if let Some(init_fn) = desc.init {
            let cfg_ptr = if cfg_json.is_empty() {
                ptr::null()
            } else {
                cfg_json.as_ptr()
            };
            // SAFETY: `host_table_ptr`, `cfg_ptr..cfg_len`, and `&mut state` are valid for `init`.
            let init_status = catch_unwind(AssertUnwindSafe(|| unsafe {
                init_fn(host_table_ptr, cfg_ptr, cfg_json.len(), &raw mut state)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);
            if init_status != ADS_OK {
                return Err(PluginError::PluginInitFailed {
                    status: init_status,
                    message: String::from("plugin init() returned non-OK status"),
                });
            }
        }

        Ok(LoadedNativePlugin {
            state,
            shutdown: desc.shutdown,
            ops,
            kind: expected_kind,
            plugin_id,
            plugin_version,
            host,
            host_table,
            _library: library,
        })
    }
}

/// Live in-process native `ADS_ABI_V1` plugin instance.
///
/// # RAII Teardown Ordering
///
/// `Drop::drop` invokes `shutdown(self.state)` **before** any struct fields are dropped, so
/// `_library` (`Arc<Library>`) and `host` remain alive throughout `shutdown(state)`.
pub struct LoadedNativePlugin {
    state: *mut c_void,
    shutdown: Option<unsafe extern "C" fn(state: *mut c_void)>,
    ops: AdsPluginOpsV1,
    kind: PluginKind,
    plugin_id: Option<String>,
    plugin_version: Option<String>,
    host: AdsHostApi,
    host_table: Arc<AdsHostApiV1>,
    _library: Arc<Library>,
}

// SAFETY: `ADS_ABI_V1` plugins are required to be thread-safe (`Send + Sync` in SDK) or serialized
// by the host caller (e.g. single-threaded `ads-plugin-host` worker).
#[allow(unsafe_code)]
unsafe impl Send for LoadedNativePlugin {}
// SAFETY: Same as `Send`.
#[allow(unsafe_code)]
unsafe impl Sync for LoadedNativePlugin {}

impl fmt::Debug for LoadedNativePlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedNativePlugin")
            .field("kind", &self.kind)
            .field("plugin_id", &self.plugin_id)
            .field("plugin_version", &self.plugin_version)
            .finish_non_exhaustive()
    }
}

impl Drop for LoadedNativePlugin {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown {
            let state = self.state;
            self.state = ptr::null_mut();
            // SAFETY: `_library` and `host` are still alive during `Drop::drop` (fields are dropped
            // strictly after `Drop::drop` returns), so `shutdown` and `state` are valid.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                shutdown(state);
            }));
        }
    }
}

impl LoadedNativePlugin {
    /// Returns the loaded plugin kind.
    #[must_use]
    pub const fn kind(&self) -> PluginKind {
        self.kind
    }

    /// Returns the plugin ID reported in `AdsPluginDescriptorV1`, if present.
    #[must_use]
    pub fn plugin_id(&self) -> Option<&str> {
        self.plugin_id.as_deref()
    }

    /// Returns the plugin version reported in `AdsPluginDescriptorV1`, if present.
    #[must_use]
    pub fn plugin_version(&self) -> Option<&str> {
        self.plugin_version.as_deref()
    }

    /// Returns a reference to the backing [`AdsHostApi`].
    #[must_use]
    pub const fn host_api(&self) -> &AdsHostApi {
        &self.host
    }

    /// Invokes `validate_batch` on a `Validator` plugin.
    #[allow(unsafe_code)]
    pub fn validate_batch(
        &self,
        detector_key: &str,
        candidates: &[&[u8]],
    ) -> Result<Vec<Verdict>, PluginError> {
        let AdsPluginOpsV1::Validator(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let validate_fn = ops
            .validate_batch
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("validator missing validate_batch"),
            })?;

        let slices: Vec<AdsSlice> = candidates
            .iter()
            .map(|c| AdsSlice {
                ptr: if c.is_empty() {
                    ptr::null()
                } else {
                    c.as_ptr()
                },
                len: c.len(),
            })
            .collect();
        let mut raw_verdicts = vec![2u8; candidates.len()];
        let (key_ptr, key_len) = str_ptr(detector_key);
        let slices_ptr = slice_ptr(&slices);
        let verdicts_ptr = slice_mut_ptr(&mut raw_verdicts);

        // SAFETY: All slices and `raw_verdicts` live for the duration of the FFI call.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            validate_fn(
                self.state,
                key_ptr,
                key_len,
                slices_ptr,
                slices.len(),
                verdicts_ptr,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("validate_batch returned non-OK status"),
            });
        }

        raw_verdicts
            .into_iter()
            .map(|b| match b {
                0 => Ok(Verdict::Fail),
                1 => Ok(Verdict::Pass),
                2 => Ok(Verdict::Unknown),
                other => Err(PluginError::InvalidVerdictByte(other)),
            })
            .collect()
    }

    /// Invokes `analyze_batch` on an `Analyzer` plugin.
    #[allow(unsafe_code)]
    pub fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        let AdsPluginOpsV1::Analyzer(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let analyze_fn = ops
            .analyze_batch
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("analyzer missing analyze_batch"),
            })?;
        let free_fn = ops
            .free_findings
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("analyzer missing free_findings"),
            })?;

        let raw_chunks: Vec<AdsChunkInputV1> = chunks
            .iter()
            .map(|c| {
                let (field_ptr, field_len) = opt_str_ptr(c.field_name.as_deref());
                AdsChunkInputV1 {
                    chunk_id: c.chunk_id,
                    data: AdsSlice {
                        ptr: if c.data.is_empty() {
                            ptr::null()
                        } else {
                            c.data.as_ptr()
                        },
                        len: c.data.len(),
                    },
                    field_name_utf8: field_ptr,
                    field_name_len: field_len,
                }
            })
            .collect();

        let mut out_ptr: *mut AdsSpanFindingV1 = ptr::null_mut();
        let mut out_count: usize = 0;
        let chunks_ptr = slice_ptr(&raw_chunks);

        // SAFETY: `raw_chunks` borrows `chunks`, which outlives this call.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            analyze_fn(
                self.state,
                chunks_ptr,
                raw_chunks.len(),
                &raw mut out_ptr,
                &raw mut out_count,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("analyze_batch returned non-OK status"),
            });
        }

        let mut findings = Vec::with_capacity(out_count);
        let parse_res: Result<(), PluginError> = (|| {
            if out_count > 0 {
                if out_ptr.is_null() {
                    return Err(PluginError::PluginInvocationFailed {
                        status: ADS_ERR_INVALID_ARGUMENT,
                        message: String::from(
                            "analyze_batch returned NULL findings with count > 0",
                        ),
                    });
                }
                // SAFETY: Plugin guarantees `[out_ptr, out_ptr + out_count)` is valid until `free_findings`.
                let raw_slice = unsafe { slice::from_raw_parts(out_ptr, out_count) };
                for item in raw_slice {
                    if item.reserved != [0; 4] {
                        return Err(PluginError::PluginInvocationFailed {
                            status: ADS_ERR_INVALID_ARGUMENT,
                            message: String::from(
                                "analyze_batch returned non-zero reserved bytes in ads_span_finding_v1_t",
                            ),
                        });
                    }
                    // SAFETY: String pointer valid until `free_findings`.
                    let detector_key = unsafe {
                        decode_utf8_required(item.detector_key_utf8, item.detector_key_len)
                    }?;
                    findings.push(RuntimeSpanFinding {
                        chunk_id: item.chunk_id,
                        detector_key,
                        start: item.start,
                        end: item.end,
                        confidence_bp: item.confidence_bp,
                        external_llr: (item.has_external_llr != 0).then_some(item.external_llr),
                        signal_flags: item.signal_flags & ADS_SPAN_SIGNAL_BOOST_ONLY,
                    });
                }
            }
            Ok(())
        })();

        if !out_ptr.is_null() {
            // SAFETY: Releases plugin-allocated findings array returned by `analyze_batch`.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                free_fn(self.state, out_ptr, out_count);
            }));
        }

        parse_res?;
        Ok(findings)
    }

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

    /// Returns the exporter format ID (`format_id_utf8`) for an `Exporter` plugin.
    #[must_use]
    pub fn exporter_format_id(&self) -> Option<String> {
        let AdsPluginOpsV1::Exporter(ops) = self.ops else {
            return None;
        };
        read_optional_cstr(ops.format_id_utf8)
    }

    /// Returns whether the `Exporter` plugin supports streaming into `sink`.
    #[must_use]
    pub const fn exporter_supports_streaming(&self) -> bool {
        matches!(self.ops, AdsPluginOpsV1::Exporter(ops) if ops.supports_streaming != 0)
    }

    /// Starts an export session (`begin_export_v2`, falling back to v1.1 `begin_export`).
    #[allow(unsafe_code)]
    pub fn begin_export<'a>(
        &'a self,
        meta_json: &[u8],
        sink: Box<dyn RuntimeExportSink + 'a>,
    ) -> Result<NativeExportSession<'a>, PluginError> {
        let AdsPluginOpsV1::Exporter(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };

        // Resolve begin_export function BEFORE allocating `ExportSinkHolder` to avoid leaking on None.
        let begin_v2 = if ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE {
            ops.begin_export_v2
        } else {
            None
        };
        let begin_v1 = if begin_v2.is_none() {
            Some(
                ops.begin_export
                    .ok_or(PluginError::PluginInvocationFailed {
                        status: ADS_ERR_INVALID_ARGUMENT,
                        message: String::from("exporter missing begin_export"),
                    })?,
            )
        } else {
            None
        };

        let sink_holder_ptr = Box::into_raw(Box::new(ExportSinkHolder {
            sink,
            raw_sink: AdsExportSinkV1 {
                struct_size: ADS_EXPORT_SINK_V1_2_STRUCT_SIZE,
                reserved: 0,
                sink_ctx: ptr::null_mut(),
                write: Some(export_sink_write_cb),
                flush: Some(export_sink_flush_cb),
                check_cancelled: Some(export_sink_check_cancelled_cb),
            },
        }));
        // SAFETY: `sink_holder_ptr` is uniquely owned heap memory; setting self-referential
        // `sink_ctx` and taking stable pointer to `raw_sink` valid until `NativeExportSession::drop`.
        let raw_sink_ptr: *const AdsExportSinkV1 = unsafe {
            (*sink_holder_ptr).raw_sink.sink_ctx = sink_holder_ptr.cast::<c_void>();
            &raw const (*sink_holder_ptr).raw_sink
        };
        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.host_table);
        let meta_ptr = slice_ptr(meta_json);

        let mut export_ctx: *mut c_void = ptr::null_mut();
        let status = if let Some(begin_v2) = begin_v2 {
            // SAFETY: `host_ptr`, `meta_ptr..len`, `raw_sink_ptr`, `&mut export_ctx` are valid.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                begin_v2(
                    self.state,
                    host_ptr,
                    meta_ptr,
                    meta_json.len(),
                    raw_sink_ptr,
                    &raw mut export_ctx,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else if let Some(begin_v1) = begin_v1 {
            // SAFETY: `meta_ptr..len`, `raw_sink_ptr`, `&mut export_ctx` are valid.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                begin_v1(
                    self.state,
                    meta_ptr,
                    meta_json.len(),
                    raw_sink_ptr,
                    &raw mut export_ctx,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else {
            unreachable!("begin_v1 is Some whenever begin_v2 is None")
        };

        if status != ADS_OK {
            // SAFETY: `begin_export*` failed, so plugin does not retain `sink_holder_ptr`.
            drop(unsafe { Box::from_raw(sink_holder_ptr) });
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("begin_export returned non-OK status"),
            });
        }

        Ok(NativeExportSession {
            plugin: self,
            ops,
            export_ctx,
            sink_holder_ptr,
            finished: false,
        })
    }

    /// Probes whether the current CPU/platform supports this v1.3 `Engine` plugin.
    #[allow(unsafe_code)]
    pub fn probe_platform(&self) -> Result<(), PluginError> {
        let AdsPluginOpsV1::Engine(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let probe_fn = ops.probe_platform.ok_or(PluginError::EngineAbiTooOld {
            plugin_id: self
                .plugin_id
                .clone()
                .unwrap_or_else(|| String::from("unknown")),
            found_struct_size: ops.struct_size,
            required_struct_size: ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
        })?;
        // SAFETY: `self.state` is live for the lifetime of `self`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe { probe_fn(self.state) }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: if status == ADS_ERR_UNSUPPORTED {
                    String::from("engine probe_platform returned ADS_ERR_UNSUPPORTED")
                } else {
                    String::from("engine probe_platform returned non-OK status")
                },
            });
        }
        Ok(())
    }

    /// Compiles canonical v1 `rules_json` into an immutable [`NativeEngineProgram`] and queries
    /// v1.3 `get_program_info` (with 2-step resize on `ADS_ERR_BUFFER_TOO_SMALL`).
    ///
    /// Returns [`NativeEngineCompileOutcome::ProgramInfoUnsupported`] strictly when
    /// `get_program_info` returns `ADS_ERR_UNSUPPORTED` (`15`), distinguishing it from
    /// `compile_rules` errors.
    ///
    /// Does not hold a persistent `ComputeScratch` lease; `prog` is wrapped in a RAII
    /// [`NativeEngineProgram`] immediately after `compile_rules` returns `ADS_OK` so
    /// `destroy_program` is guaranteed even if `get_program_info` fails.
    #[allow(unsafe_code, clippy::too_many_lines)]
    pub fn compile_engine_rules_checked(
        self: &Arc<Self>,
        rules_json: &[u8],
    ) -> Result<NativeEngineCompileOutcome, PluginError> {
        let AdsPluginOpsV1::Engine(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let compile_fn = ops
            .compile_rules
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("engine missing compile_rules"),
            })?;
        let get_info_fn = ops.get_program_info.ok_or(PluginError::EngineAbiTooOld {
            plugin_id: self
                .plugin_id
                .clone()
                .unwrap_or_else(|| String::from("unknown")),
            found_struct_size: ops.struct_size,
            required_struct_size: ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
        })?;

        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.host_table);
        let rules_ptr = slice_ptr(rules_json);
        let mut prog_ptr: *mut c_void = ptr::null_mut();

        // SAFETY: `self.state`, `host_ptr`, `rules_ptr..rules_json.len()`, and `&mut prog_ptr` are valid.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            compile_fn(
                self.state,
                host_ptr,
                rules_ptr,
                rules_json.len(),
                &raw mut prog_ptr,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("engine compile_rules returned non-OK status"),
            });
        }
        if prog_ptr.is_null() {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("engine compile_rules returned NULL program pointer"),
            });
        }

        // Wrap immediately in RAII `NativeEngineProgram` so `destroy_program` always runs on error.
        let mut program = NativeEngineProgram {
            plugin: Arc::clone(self),
            ops,
            prog: prog_ptr,
            info: AdsEngineProgramInfoV1 {
                struct_size: ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE,
                compiled_rule_count: 0,
                som_rule_count: 0,
                end_only_rule_count: 0,
                rejected_rule_count: 0,
                reserved: 0,
                database_bytes: 0,
                scratch_bytes: 0,
            },
            rule_statuses: Vec::new(),
        };

        let mut raw_statuses = vec![0u8; 64];
        let mut out_count: usize = 0;
        let mut raw_info = MaybeUninit::<AdsEngineProgramInfoV1>::zeroed();
        // SAFETY: Pre-populating `struct_size` before calling `get_program_info`.
        unsafe {
            (*raw_info.as_mut_ptr()).struct_size = ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE;
        }

        // SAFETY: `program.prog`, `raw_info`, `raw_statuses`, and `out_count` are valid.
        let mut info_status = catch_unwind(AssertUnwindSafe(|| unsafe {
            get_info_fn(
                self.state,
                program.prog,
                raw_info.as_mut_ptr(),
                raw_statuses.as_mut_ptr(),
                raw_statuses.len(),
                &raw mut out_count,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if info_status == ADS_ERR_BUFFER_TOO_SMALL {
            if out_count <= raw_statuses.len() || out_count > MAX_DETECTORS {
                return Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_BUFFER_TOO_SMALL,
                    message: format!(
                        "engine get_program_info requested invalid rule_statuses capacity {out_count} (current {}, max {MAX_DETECTORS})",
                        raw_statuses.len()
                    ),
                });
            }
            raw_statuses.resize(out_count, 0);
            raw_info = MaybeUninit::<AdsEngineProgramInfoV1>::zeroed();
            // SAFETY: Pre-populating `struct_size` before retry.
            unsafe {
                (*raw_info.as_mut_ptr()).struct_size = ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE;
            }
            out_count = 0;
            // SAFETY: Retry once with resized `raw_statuses`.
            info_status = catch_unwind(AssertUnwindSafe(|| unsafe {
                get_info_fn(
                    self.state,
                    program.prog,
                    raw_info.as_mut_ptr(),
                    raw_statuses.as_mut_ptr(),
                    raw_statuses.len(),
                    &raw mut out_count,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        }

        if info_status == ADS_ERR_UNSUPPORTED {
            return Ok(NativeEngineCompileOutcome::ProgramInfoUnsupported);
        }
        if info_status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status: info_status,
                message: String::from("engine get_program_info returned non-OK status"),
            });
        }

        // SAFETY: Plugin returned `ADS_OK` and initialized `raw_info`.
        let info = unsafe { raw_info.assume_init() };
        if info.struct_size < ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE {
            return Err(PluginError::InvalidStructSize {
                component: "ads_engine_program_info_v1_t",
                found: info.struct_size,
                min: ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE,
            });
        }
        if out_count > raw_statuses.len() {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: format!(
                    "engine get_program_info returned out_rule_status_count {out_count} > capacity {}",
                    raw_statuses.len()
                ),
            });
        }

        let mut statuses = Vec::with_capacity(out_count);
        for &byte in &raw_statuses[..out_count] {
            let decoded = match byte {
                ADS_ENGINE_RULE_STATUS_REJECTED => NativeEngineRuleStatus::Rejected,
                ADS_ENGINE_RULE_STATUS_END_ONLY => NativeEngineRuleStatus::EndOnly,
                ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST => NativeEngineRuleStatus::SomLeftmost,
                other => {
                    return Err(PluginError::PluginInvocationFailed {
                        status: ADS_ERR_INVALID_ARGUMENT,
                        message: format!("invalid engine rule status byte {other}"),
                    });
                }
            };
            statuses.push(decoded);
        }

        program.info = info;
        program.rule_statuses = statuses;
        Ok(NativeEngineCompileOutcome::Compiled(program))
    }

    /// Compiles canonical v1 `rules_json` into an immutable [`NativeEngineProgram`], mapping
    /// `ProgramInfoUnsupported` to `PluginError::PluginInvocationFailed { status: ADS_ERR_UNSUPPORTED, .. }`.
    pub fn compile_engine_rules(
        self: &Arc<Self>,
        rules_json: &[u8],
    ) -> Result<NativeEngineProgram, PluginError> {
        match self.compile_engine_rules_checked(rules_json)? {
            NativeEngineCompileOutcome::Compiled(program) => Ok(program),
            NativeEngineCompileOutcome::ProgramInfoUnsupported => {
                Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_UNSUPPORTED,
                    message: String::from("engine get_program_info returned ADS_ERR_UNSUPPORTED"),
                })
            }
        }
    }
}

/// Outcome of [`LoadedNativePlugin::compile_engine_rules_checked`].
#[derive(Debug)]
pub enum NativeEngineCompileOutcome {
    /// Rules compiled and `get_program_info` succeeded.
    Compiled(NativeEngineProgram),
    /// `compile_rules` succeeded, but `get_program_info` returned `ADS_ERR_UNSUPPORTED` (`15`);
    /// the compiled native program has already been destroyed via RAII.
    ProgramInfoUnsupported,
}

/// Initial pre-allocated match buffer capacity (`256` entries) for [`NativeEngineScratch`].
pub const INITIAL_ENGINE_MATCH_BUF_CAP: usize = 256;

/// Per-rule compilation status reported by `ads_engine_ops_v1_t::get_program_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeEngineRuleStatus {
    /// Rule was rejected by the external engine (`ADS_ENGINE_RULE_STATUS_REJECTED = 0`).
    Rejected,
    /// Rule compiled in end-only mode (`ADS_ENGINE_RULE_STATUS_END_ONLY = 1`).
    EndOnly,
    /// Rule compiled with `SOM_LEFTMOST` support (`ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST = 2`).
    SomLeftmost,
}

/// Compiled native v1.3 engine program (`Send + Sync`) with strict RAII teardown:
/// `destroy_program` executes strictly before `LoadedNativePlugin::drop` (`shutdown -> dlclose`).
pub struct NativeEngineProgram {
    plugin: Arc<LoadedNativePlugin>,
    ops: AdsEngineOpsV1,
    prog: *mut c_void,
    info: AdsEngineProgramInfoV1,
    rule_statuses: Vec<NativeEngineRuleStatus>,
}

// SAFETY: Compiled `ads_engine_ops_v1_t` programs are immutable and thread-safe for concurrent
// `new_scratch` and `scan_window` calls with distinct per-thread scratches.
#[allow(unsafe_code)]
unsafe impl Send for NativeEngineProgram {}
// SAFETY: Same as `Send`.
#[allow(unsafe_code)]
unsafe impl Sync for NativeEngineProgram {}

impl fmt::Debug for NativeEngineProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeEngineProgram")
            .field("info", &self.info)
            .field("rule_statuses_len", &self.rule_statuses.len())
            .finish_non_exhaustive()
    }
}

impl Drop for NativeEngineProgram {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.prog.is_null()
            && let Some(destroy_fn) = self.ops.destroy_program
        {
            let prog = self.prog;
            self.prog = ptr::null_mut();
            // SAFETY: `self.plugin` is dropped strictly after `Drop::drop` finishes, so
            // `plugin.state` and the shared library remain live throughout `destroy_program`.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                destroy_fn(self.plugin.state, prog);
            }));
        }
    }
}

impl NativeEngineProgram {
    /// Returns the `AdsEngineProgramInfoV1` metadata reported by `get_program_info`.
    #[must_use]
    pub const fn info(&self) -> &AdsEngineProgramInfoV1 {
        &self.info
    }

    /// Returns per-rule compilation statuses in the exact order of `rules_json`.
    #[must_use]
    pub fn rule_statuses(&self) -> &[NativeEngineRuleStatus] {
        &self.rule_statuses
    }

    /// Returns the compiled database memory footprint in bytes.
    #[must_use]
    pub const fn database_bytes(&self) -> u64 {
        self.info.database_bytes
    }

    /// Returns the per-thread native scratch footprint in bytes (`hs_scratch_bytes`).
    #[must_use]
    pub const fn scratch_bytes(&self) -> u64 {
        self.info.scratch_bytes
    }

    /// Allocates a per-worker [`NativeEngineScratch`] (`Send`, `!Sync`) bound to this program.
    #[allow(unsafe_code)]
    pub fn new_scratch(self: &Arc<Self>) -> Result<NativeEngineScratch, PluginError> {
        let new_scratch_fn = self
            .ops
            .new_scratch
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("engine missing new_scratch"),
            })?;

        let mut scratch_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `self.plugin.state` and `self.prog` are valid for the lifetime of `self`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            new_scratch_fn(self.plugin.state, self.prog, &raw mut scratch_ptr)
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("engine new_scratch returned non-OK status"),
            });
        }
        if scratch_ptr.is_null() {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("engine new_scratch returned NULL scratch pointer"),
            });
        }

        let zero_match = AdsEngineMatchV1 {
            rule_index: 0,
            match_flags: 0,
            reserved: [0; 3],
            start: 0,
            end: 0,
        };
        let mut match_buf = Vec::new();
        match_buf.reserve_exact(INITIAL_ENGINE_MATCH_BUF_CAP);
        match_buf.resize(INITIAL_ENGINE_MATCH_BUF_CAP, zero_match);

        Ok(NativeEngineScratch {
            program: Arc::clone(self),
            scratch: scratch_ptr,
            pattern_scratch: PatternScratch::new(),
            match_buf,
            _not_sync: PhantomData,
        })
    }
}

/// Per-worker mutable native engine scratch (`Send`, `!Sync`) with strict RAII teardown:
/// `destroy_scratch -> destroy_program -> shutdown -> dlclose`.
pub struct NativeEngineScratch {
    program: Arc<NativeEngineProgram>,
    scratch: *mut c_void,
    pattern_scratch: PatternScratch,
    match_buf: Vec<AdsEngineMatchV1>,
    _not_sync: PhantomData<Cell<()>>,
}

// SAFETY: A `NativeEngineScratch` is owned exclusively by one worker thread at a time (`!Sync`)
// and may be moved across threads (`Send`) while holding an `Arc<NativeEngineProgram>`.
#[allow(unsafe_code)]
unsafe impl Send for NativeEngineScratch {}

impl fmt::Debug for NativeEngineScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeEngineScratch")
            .field("match_buf_cap", &self.match_buf.capacity())
            .field("memory_bytes", &self.memory_bytes())
            .finish_non_exhaustive()
    }
}

impl Drop for NativeEngineScratch {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.scratch.is_null()
            && let Some(destroy_fn) = self.program.ops.destroy_scratch
        {
            let scratch = self.scratch;
            self.scratch = ptr::null_mut();
            // SAFETY: `self.program` is dropped strictly after `Drop::drop` finishes, guaranteeing
            // `destroy_scratch` runs before `destroy_program -> shutdown -> dlclose`.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                destroy_fn(self.program.plugin.state, scratch);
            }));
        }
    }
}

impl NativeEngineScratch {
    /// Returns total working-buffer footprint in bytes:
    /// `hs_scratch_bytes + match_buf.capacity() * size_of::<AdsEngineMatchV1>() + pattern_scratch.total_bytes()`.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        let hs_scratch_bytes = usize::try_from(self.program.scratch_bytes()).unwrap_or(usize::MAX);
        let match_buf_bytes = self
            .match_buf
            .capacity()
            .saturating_mul(size_of::<AdsEngineMatchV1>());
        hs_scratch_bytes
            .saturating_add(match_buf_bytes)
            .saturating_add(self.pattern_scratch.total_bytes())
    }

    /// Releases oversized match buffer capacity (shrinking back to [`INITIAL_ENGINE_MATCH_BUF_CAP`])
    /// and any dynamic heap bitsets in `pattern_scratch`.
    pub fn reset(&mut self) {
        if self.match_buf.capacity() > INITIAL_ENGINE_MATCH_BUF_CAP {
            let zero_match = AdsEngineMatchV1 {
                rule_index: 0,
                match_flags: 0,
                reserved: [0; 3],
                start: 0,
                end: 0,
            };
            self.match_buf = Vec::new();
            self.match_buf.reserve_exact(INITIAL_ENGINE_MATCH_BUF_CAP);
            self.match_buf
                .resize(INITIAL_ENGINE_MATCH_BUF_CAP, zero_match);
        }
        if self.pattern_scratch.heap_bytes() > 0 {
            self.pattern_scratch = PatternScratch::new();
        }
    }

    /// Scans `text` via `ads_engine_ops_v1_t::scan_window`, performing at most one resize retry on
    /// `ADS_ERR_BUFFER_TOO_SMALL` bounded by `max_budget_bytes`.
    pub fn scan_window(
        &mut self,
        text: &[u8],
        max_budget_bytes: usize,
    ) -> Result<&[AdsEngineMatchV1], DetectError> {
        self.scan_window_with_pattern_scratch(text, max_budget_bytes)
            .map(|(matches, _, _)| matches)
    }

    /// Same as [`Self::scan_window`], returning a split borrow of raw matches, the reusable
    /// inline [`PatternScratch`], and the remaining byte budget available to `PatternScratch`
    /// (`max_budget_bytes - hs_scratch_bytes - match_buf_bytes`).
    #[allow(unsafe_code, clippy::too_many_lines)]
    pub fn scan_window_with_pattern_scratch(
        &mut self,
        text: &[u8],
        max_budget_bytes: usize,
    ) -> Result<(&[AdsEngineMatchV1], &mut PatternScratch, usize), DetectError> {
        let scan_fn = self.program.ops.scan_window.ok_or_else(|| {
            DetectError::InvalidArgument(String::from("engine missing scan_window"))
        })?;

        let data_ptr = slice_ptr(text);
        let mut out_count: usize = 0;

        // SAFETY: `self.program.plugin.state`, `self.program.prog`, `self.scratch`, `data_ptr..len`,
        // `self.match_buf`, and `&mut out_count` are valid for the duration of `scan_window`.
        let mut status = catch_unwind(AssertUnwindSafe(|| unsafe {
            scan_fn(
                self.program.plugin.state,
                self.program.prog,
                self.scratch,
                data_ptr,
                text.len(),
                self.match_buf.as_mut_ptr(),
                self.match_buf.len(),
                &raw mut out_count,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status == ADS_ERR_BUFFER_TOO_SMALL {
            if out_count <= self.match_buf.len() {
                return Err(DetectError::InvalidArgument(format!(
                    "engine scan_window returned BUFFER_TOO_SMALL with count {out_count} <= cap {}",
                    self.match_buf.len()
                )));
            }
            let hs_scratch_bytes =
                usize::try_from(self.program.scratch_bytes()).unwrap_or(usize::MAX);
            let needed_match_bytes = out_count.saturating_mul(size_of::<AdsEngineMatchV1>());
            let projected_bytes = hs_scratch_bytes
                .saturating_add(needed_match_bytes)
                .saturating_add(self.pattern_scratch.total_bytes());
            if projected_bytes > max_budget_bytes {
                return Err(DetectError::ScratchLimitExceeded {
                    used_or_requested: projected_bytes,
                    limit: max_budget_bytes,
                });
            }

            let zero_match = AdsEngineMatchV1 {
                rule_index: 0,
                match_flags: 0,
                reserved: [0; 3],
                start: 0,
                end: 0,
            };
            self.match_buf = Vec::new();
            self.match_buf.reserve_exact(out_count);
            self.match_buf.resize(out_count, zero_match);

            let actual_bytes = self.memory_bytes();
            if actual_bytes > max_budget_bytes {
                // Reclaim oversized buffer so subsequent `memory_bytes()` calls do not stay over budget.
                self.match_buf = Vec::new();
                if hs_scratch_bytes
                    .saturating_add(
                        INITIAL_ENGINE_MATCH_BUF_CAP.saturating_mul(size_of::<AdsEngineMatchV1>()),
                    )
                    .saturating_add(self.pattern_scratch.total_bytes())
                    <= max_budget_bytes
                {
                    self.match_buf.reserve_exact(INITIAL_ENGINE_MATCH_BUF_CAP);
                    self.match_buf
                        .resize(INITIAL_ENGINE_MATCH_BUF_CAP, zero_match);
                }
                return Err(DetectError::ScratchLimitExceeded {
                    used_or_requested: actual_bytes,
                    limit: max_budget_bytes,
                });
            }

            out_count = 0;
            // SAFETY: Single retry with resized `self.match_buf`.
            status = catch_unwind(AssertUnwindSafe(|| unsafe {
                scan_fn(
                    self.program.plugin.state,
                    self.program.prog,
                    self.scratch,
                    data_ptr,
                    text.len(),
                    self.match_buf.as_mut_ptr(),
                    self.match_buf.len(),
                    &raw mut out_count,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        }

        if status != ADS_OK {
            return Err(if status == ADS_ERR_RESOURCE_LIMIT {
                DetectError::ScratchLimitExceeded {
                    used_or_requested: self.memory_bytes(),
                    limit: max_budget_bytes,
                }
            } else {
                DetectError::InvalidArgument(format!(
                    "engine scan_window failed with status {status}"
                ))
            });
        }

        if out_count > self.match_buf.len() {
            return Err(DetectError::InvalidArgument(format!(
                "engine scan_window returned out_match_count {out_count} > capacity {}",
                self.match_buf.len()
            )));
        }

        let hs_scratch_bytes = usize::try_from(self.program.scratch_bytes()).unwrap_or(usize::MAX);
        let match_buf_bytes = self
            .match_buf
            .capacity()
            .saturating_mul(size_of::<AdsEngineMatchV1>());
        let pattern_scratch_limit = max_budget_bytes
            .saturating_sub(hs_scratch_bytes)
            .saturating_sub(match_buf_bytes);

        Ok((
            &self.match_buf[..out_count],
            &mut self.pattern_scratch,
            pattern_scratch_limit,
        ))
    }
}

/// Active native exporter session with RAII `abort_export` fallback on `Drop`.
pub struct NativeExportSession<'a> {
    plugin: &'a LoadedNativePlugin,
    ops: AdsExporterOpsV1,
    export_ctx: *mut c_void,
    sink_holder_ptr: *mut ExportSinkHolder<'a>,
    finished: bool,
}

impl fmt::Debug for NativeExportSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeExportSession")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl NativeExportSession<'_> {
    /// Writes a scanned object summary (`write_object_v2`, falling back to v1.1 `write_object`).
    #[allow(unsafe_code)]
    pub fn write_object(&mut self, obj: &RuntimeExportObject) -> Result<(), PluginError> {
        let (uri_ptr, uri_len) = str_ptr(&obj.source_uri);
        let (fmt_ptr, fmt_len) = opt_str_ptr(obj.format.as_deref());
        let status = if self.ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE
            && let Some(write_v2) = self.ops.write_object_v2
        {
            let (skip_ptr, skip_len) = opt_str_ptr(obj.skip_reason.as_deref());
            let (err_ptr, err_len) = opt_str_ptr(obj.error_message.as_deref());
            let raw = AdsExportObjectV1_2 {
                struct_size: ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE,
                status: obj.status as u32,
                object_id: obj.object_id,
                source_uri_utf8: uri_ptr,
                source_uri_len: uri_len,
                format_utf8: fmt_ptr,
                format_len: fmt_len,
                total_bytes: obj.total_bytes,
                finding_count: obj.finding_count,
                scanned_bytes: obj.scanned_bytes,
                distinct_value_count: obj.distinct_value_count,
                skip_reason_utf8: skip_ptr,
                skip_reason_len: skip_len,
                error_message_utf8: err_ptr,
                error_message_len: err_len,
            };
            // SAFETY: `raw` borrows `obj` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v2(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else {
            let write_v1 = self
                .ops
                .write_object
                .ok_or(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: String::from("exporter missing write_object"),
                })?;
            #[allow(clippy::cast_possible_truncation)]
            let raw = AdsExportObjectV1 {
                struct_size: size_of::<AdsExportObjectV1>() as u32,
                reserved: 0,
                object_id: obj.object_id,
                source_uri_utf8: uri_ptr,
                source_uri_len: uri_len,
                format_utf8: fmt_ptr,
                format_len: fmt_len,
                total_bytes: obj.total_bytes,
                finding_count: obj.finding_count,
            };
            // SAFETY: `raw` borrows `obj` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v1(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        };
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("write_object returned non-OK status"),
            });
        }
        Ok(())
    }

    /// Writes a finding DTO (`write_finding_v2`, falling back to v1.1 `write_finding`).
    #[allow(unsafe_code)]
    pub fn write_finding(&mut self, finding: &RuntimeExportFinding) -> Result<(), PluginError> {
        let (uri_ptr, uri_len) = str_ptr(&finding.source_uri);
        let (fmt_ptr, fmt_len) = opt_str_ptr(finding.format.as_deref());
        let (key_ptr, key_len) = str_ptr(&finding.detector_key);
        let (name_ptr, name_len) = str_ptr(&finding.detector_name);
        let (cat_ptr, cat_len) = str_ptr(&finding.category);
        let (jur_ptr, jur_len) = opt_str_ptr(finding.jurisdiction.as_deref());
        let (mp_ptr, mp_len) = str_ptr(&finding.masked_preview);
        let (loc_ptr, loc_len) = str_ptr(&finding.locator);
        let (ctx_ptr, ctx_len) = opt_str_ptr(finding.sanitized_context.as_deref());
        let (raw_ptr, raw_len) = opt_str_ptr(finding.raw_value.as_deref());

        let status = if self.ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE
            && let Some(write_v2) = self.ops.write_finding_v2
        {
            let (hmac_ptr, hmac_len) = opt_str_ptr(finding.value_hmac.as_deref());
            let raw = AdsExportFindingV1_2 {
                struct_size: ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE,
                severity: finding.severity,
                confidence_bp: finding.confidence_bp,
                object_id: finding.object_id,
                source_uri_utf8: uri_ptr,
                source_uri_len: uri_len,
                format_utf8: fmt_ptr,
                format_len: fmt_len,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                detector_name_utf8: name_ptr,
                detector_name_len: name_len,
                category_utf8: cat_ptr,
                category_len: cat_len,
                jurisdiction_utf8: jur_ptr,
                jurisdiction_len: jur_len,
                masked_preview_utf8: mp_ptr,
                masked_preview_len: mp_len,
                locator_utf8: loc_ptr,
                locator_len: loc_len,
                sanitized_context_utf8: ctx_ptr,
                sanitized_context_len: ctx_len,
                raw_value_utf8: raw_ptr,
                raw_value_len: raw_len,
                reveal_status: finding.reveal_status,
                reserved: 0,
                value_hmac_utf8: hmac_ptr,
                value_hmac_len: hmac_len,
            };
            // SAFETY: `raw` borrows `finding` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v2(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else {
            let write_v1 = self
                .ops
                .write_finding
                .ok_or(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: String::from("exporter missing write_finding"),
                })?;
            #[allow(clippy::cast_possible_truncation)]
            let raw = AdsExportFindingV1 {
                struct_size: size_of::<AdsExportFindingV1>() as u32,
                severity: finding.severity,
                confidence_bp: finding.confidence_bp,
                object_id: finding.object_id,
                source_uri_utf8: uri_ptr,
                source_uri_len: uri_len,
                format_utf8: fmt_ptr,
                format_len: fmt_len,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                detector_name_utf8: name_ptr,
                detector_name_len: name_len,
                category_utf8: cat_ptr,
                category_len: cat_len,
                jurisdiction_utf8: jur_ptr,
                jurisdiction_len: jur_len,
                masked_preview_utf8: mp_ptr,
                masked_preview_len: mp_len,
                locator_utf8: loc_ptr,
                locator_len: loc_len,
                sanitized_context_utf8: ctx_ptr,
                sanitized_context_len: ctx_len,
                raw_value_utf8: raw_ptr,
                raw_value_len: raw_len,
                reveal_status: finding.reveal_status,
                reserved: 0,
            };
            // SAFETY: `raw` borrows `finding` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v1(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        };
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("write_finding returned non-OK status"),
            });
        }
        Ok(())
    }

    /// Writes a distinct-value summary (`write_distinct_v2`, falling back to v1.1 `write_distinct`).
    #[allow(unsafe_code)]
    pub fn write_distinct(&mut self, distinct: &RuntimeExportDistinct) -> Result<(), PluginError> {
        let (key_ptr, key_len) = str_ptr(&distinct.detector_key);
        let (name_ptr, name_len) = str_ptr(&distinct.detector_name);
        let (cat_ptr, cat_len) = str_ptr(&distinct.category);
        let (mp_ptr, mp_len) = str_ptr(&distinct.masked_preview);
        let (raw_ptr, raw_len) = opt_str_ptr(distinct.raw_value.as_deref());

        let status = if self.ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE
            && let Some(write_v2) = self.ops.write_distinct_v2
        {
            let (hmac_ptr, hmac_len) = opt_str_ptr(distinct.value_hmac.as_deref());
            let raw = AdsExportDistinctV1_2 {
                struct_size: ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE,
                severity: distinct.severity,
                reserved: 0,
                total_count: distinct.total_count,
                affected_object_count: distinct.affected_object_count,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                detector_name_utf8: name_ptr,
                detector_name_len: name_len,
                category_utf8: cat_ptr,
                category_len: cat_len,
                masked_preview_utf8: mp_ptr,
                masked_preview_len: mp_len,
                raw_value_utf8: raw_ptr,
                raw_value_len: raw_len,
                reveal_status: distinct.reveal_status,
                reserved2: 0,
                value_hmac_utf8: hmac_ptr,
                value_hmac_len: hmac_len,
            };
            // SAFETY: `raw` borrows `distinct` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v2(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else {
            let write_v1 = self
                .ops
                .write_distinct
                .ok_or(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: String::from("exporter missing write_distinct"),
                })?;
            #[allow(clippy::cast_possible_truncation)]
            let raw = AdsExportDistinctV1 {
                struct_size: size_of::<AdsExportDistinctV1>() as u32,
                severity: distinct.severity,
                reserved: 0,
                total_count: distinct.total_count,
                affected_object_count: distinct.affected_object_count,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                detector_name_utf8: name_ptr,
                detector_name_len: name_len,
                category_utf8: cat_ptr,
                category_len: cat_len,
                masked_preview_utf8: mp_ptr,
                masked_preview_len: mp_len,
                raw_value_utf8: raw_ptr,
                raw_value_len: raw_len,
                reveal_status: distinct.reveal_status,
                reserved2: 0,
            };
            // SAFETY: `raw` borrows `distinct` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v1(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        };
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("write_distinct returned non-OK status"),
            });
        }
        Ok(())
    }

    /// Finalizes the export session and releases `export_ctx`.
    #[allow(unsafe_code)]
    pub fn finish(mut self) -> Result<(), PluginError> {
        self.finished = true;
        let finish_fn = self
            .ops
            .finish_export
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("exporter missing finish_export"),
            })?;
        // SAFETY: `export_ctx` was created by `begin_export*` and is consumed once here.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            finish_fn(self.plugin.state, self.export_ctx)
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        self.export_ctx = ptr::null_mut();
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("finish_export returned non-OK status"),
            });
        }
        Ok(())
    }

    /// Explicitly aborts the export session (`abort_export`).
    #[allow(unsafe_code)]
    pub fn abort(mut self) {
        self.abort_inner();
    }

    #[allow(unsafe_code)]
    fn abort_inner(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE
            && let Some(abort_fn) = self.ops.abort_export
        {
            // SAFETY: `export_ctx` was created by `begin_export*` and is aborted once.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                abort_fn(self.plugin.state, self.export_ctx);
            }));
        }
        self.export_ctx = ptr::null_mut();
    }
}

impl Drop for NativeExportSession<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        self.abort_inner();
        if !self.sink_holder_ptr.is_null() {
            let ptr = self.sink_holder_ptr;
            self.sink_holder_ptr = ptr::null_mut();
            // SAFETY: `abort_inner()` / `finish()` has already completed, so plugin will no
            // longer invoke `raw_sink` callbacks; reclaiming `Box::into_raw` heap allocation.
            drop(unsafe { Box::from_raw(ptr) });
        }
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

struct ExportSinkHolder<'a> {
    sink: Box<dyn RuntimeExportSink + 'a>,
    raw_sink: AdsExportSinkV1,
}

fn slice_ptr<T>(s: &[T]) -> *const T {
    if s.is_empty() {
        ptr::null()
    } else {
        s.as_ptr()
    }
}

fn slice_mut_ptr<T>(s: &mut [T]) -> *mut T {
    if s.is_empty() {
        ptr::null_mut()
    } else {
        s.as_mut_ptr()
    }
}

fn str_ptr(s: &str) -> (*const c_char, usize) {
    if s.is_empty() {
        (ptr::null(), 0)
    } else {
        (s.as_ptr().cast::<c_char>(), s.len())
    }
}

fn opt_str_ptr(s: Option<&str>) -> (*const c_char, usize) {
    match s {
        Some(v) => str_ptr(v),
        None => (ptr::null(), 0),
    }
}

fn opt_non_null_str_ptr(s: Option<&str>) -> (*const c_char, usize) {
    match s {
        Some("") => (ptr::NonNull::<c_char>::dangling().as_ptr(), 0),
        Some(v) => (v.as_ptr().cast::<c_char>(), v.len()),
        None => (ptr::null(), 0),
    }
}

#[allow(unsafe_code)]
fn read_optional_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Descriptor/vtable NUL-terminated static UTF-8 C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str().ok().map(str::to_owned)
}

#[allow(unsafe_code)]
unsafe fn decode_utf8_required(ptr: *const c_char, len: usize) -> Result<String, PluginError> {
    if len == 0 {
        return Ok(String::new());
    }
    if ptr.is_null() {
        return Err(PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: String::from("NULL UTF-8 pointer with non-zero length"),
        });
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: String::from("invalid UTF-8 from native plugin"),
        })
}

#[allow(unsafe_code)]
unsafe fn decode_utf8_optional(
    ptr: *const c_char,
    len: usize,
) -> Result<Option<String>, PluginError> {
    if ptr.is_null() {
        return if len == 0 {
            Ok(None)
        } else {
            Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("NULL optional UTF-8 pointer with non-zero length"),
            })
        };
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes)
        .map(|s| Some(s.to_owned()))
        .map_err(|_| PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: String::from("invalid optional UTF-8 from native plugin"),
        })
}

#[allow(unsafe_code)]
unsafe fn decode_offset_map(ptr: *const AdsOffsetMapV1_2) -> Result<Option<RuntimeOffsetMap>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Caller guarantees `ptr` points to a readable `AdsOffsetMapV1_2`.
    let raw = unsafe { &*ptr };
    if raw.struct_size < ADS_OFFSET_MAP_V1_2_STRUCT_SIZE {
        return Err(ADS_ERR_INVALID_ARGUMENT);
    }
    match raw.kind {
        ADS_OFFSET_MAP_IDENTITY => Ok(Some(RuntimeOffsetMap::Identity {
            raw_start: raw.raw_start,
            len: raw.utf8_len,
        })),
        ADS_OFFSET_MAP_RUNS => {
            if raw.entry_count > 0 && raw.entries.is_null() {
                return Err(ADS_ERR_INVALID_ARGUMENT);
            }
            let mut runs = Vec::with_capacity(raw.entry_count);
            if raw.entry_count > 0 {
                // SAFETY: Caller guarantees `[entries, entries + entry_count)` is readable.
                let slice = unsafe { slice::from_raw_parts(raw.entries, raw.entry_count) };
                for e in slice {
                    runs.push(RuntimeOffsetRun {
                        utf8_start: e.utf8_start,
                        utf8_end: e.utf8_end,
                        raw_start: e.raw_start,
                        raw_unit_len: e.raw_unit_len,
                        utf8_unit_len: e.utf8_unit_len,
                    });
                }
            }
            Ok(Some(RuntimeOffsetMap::Runs {
                raw_start: raw.raw_start,
                raw_end: raw.raw_end,
                utf8_len: raw.utf8_len,
                runs,
            }))
        }
        _ => Err(ADS_ERR_INVALID_ARGUMENT),
    }
}

#[allow(unsafe_code)]
unsafe fn decode_locator_v1(seg: &AdsLocatorSegmentV1) -> Result<LocatorSegment, i32> {
    let v2 = AdsLocatorSegmentV1_2 {
        struct_size: ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
        kind: seg.kind,
        page_or_row: u64::from(seg.page_or_row),
        col: u64::from(seg.col),
        has_byte_range: seg.has_byte_range,
        reserved: [0; 7],
        start: seg.start,
        end: seg.end,
        primary_utf8: seg.primary_utf8,
        primary_len: seg.primary_len,
        secondary_utf8: seg.secondary_utf8,
        secondary_len: seg.secondary_len,
        schema_utf8: seg.schema_utf8,
        schema_len: seg.schema_len,
        column_utf8: seg.column_utf8,
        column_len: seg.column_len,
        pk_hash: seg.pk_hash,
    };
    // SAFETY: Forwarded string pointers from `seg`.
    unsafe { decode_locator_segment_v1_2(&v2) }
}

fn encode_locator_segment_v1_2(seg: &LocatorSegment) -> AdsLocatorSegmentV1_2 {
    let mut raw = AdsLocatorSegmentV1_2 {
        struct_size: ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
        kind: 0,
        page_or_row: 0,
        col: 0,
        has_byte_range: 0,
        reserved: [0; 7],
        start: 0,
        end: 0,
        primary_utf8: ptr::null(),
        primary_len: 0,
        secondary_utf8: ptr::null(),
        secondary_len: 0,
        schema_utf8: ptr::null(),
        schema_len: 0,
        column_utf8: ptr::null(),
        column_len: 0,
        pk_hash: [0; 16],
    };
    match seg {
        LocatorSegment::FileByteRange { start, end } | LocatorSegment::Utf8Span { start, end } => {
            raw.kind = ADS_LOCATOR_FILE_BYTE_RANGE;
            raw.has_byte_range = 1;
            raw.start = *start;
            raw.end = *end;
        }
        LocatorSegment::ArchiveEntry { path } => {
            raw.kind = ADS_LOCATOR_ARCHIVE_ENTRY;
            (raw.primary_utf8, raw.primary_len) = str_ptr(path);
        }
        LocatorSegment::DocumentPage { page } => {
            raw.kind = ADS_LOCATOR_DOCUMENT_PAGE;
            raw.page_or_row = u64::from(*page);
        }
        LocatorSegment::SpreadsheetCell { sheet, row, col } => {
            raw.kind = ADS_LOCATOR_SPREADSHEET_CELL;
            (raw.primary_utf8, raw.primary_len) = str_ptr(sheet);
            raw.page_or_row = u64::from(*row);
            raw.col = u64::from(*col);
        }
        LocatorSegment::DbCell {
            table,
            pk_hash,
            column,
        } => {
            raw.kind = ADS_LOCATOR_DB_CELL;
            (raw.primary_utf8, raw.primary_len) = str_ptr(table);
            (raw.secondary_utf8, raw.secondary_len) = str_ptr(column);
            raw.pk_hash = *pk_hash;
        }
        LocatorSegment::JsonPath { path } => {
            raw.kind = ADS_LOCATOR_JSON_PATH;
            (raw.primary_utf8, raw.primary_len) = str_ptr(path);
        }
        LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            byte_range,
        } => {
            raw.kind = ADS_LOCATOR_DB_RECORD;
            (raw.schema_utf8, raw.schema_len) = opt_str_ptr(schema.as_deref());
            (raw.primary_utf8, raw.primary_len) = str_ptr(table);
            (raw.secondary_utf8, raw.secondary_len) = str_ptr(row_locator);
            (raw.column_utf8, raw.column_len) = str_ptr(column);
            if let Some((s, e)) = byte_range {
                raw.has_byte_range = 1;
                raw.start = *s;
                raw.end = *e;
            }
        }
    }
    raw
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
unsafe fn decode_record_field_v1_2(f: &AdsRecordFieldV1_2) -> Result<RuntimeRecordField, i32> {
    if f.struct_size < ADS_RECORD_FIELD_V1_2_STRUCT_SIZE {
        return Err(ADS_ERR_INVALID_ARGUMENT);
    }
    // SAFETY: Caller guarantees field string pointers are valid for the duration of this call.
    let name = unsafe { decode_utf8_required(f.name_utf8, f.name_len) }
        .map_err(|_| ADS_ERR_INVALID_ARGUMENT)?;
    // SAFETY: Same as above.
    let value = unsafe { decode_utf8_required(f.value_utf8, f.value_len) }
        .map_err(|_| ADS_ERR_INVALID_ARGUMENT)?;
    let mut segs = Vec::with_capacity(f.locator_segment_count);
    if f.locator_segment_count > 0 {
        if f.locator_segments.is_null() {
            return Err(ADS_ERR_INVALID_ARGUMENT);
        }
        // SAFETY: Caller guarantees `[locator_segments, +locator_segment_count)` is readable.
        let raw_segs =
            unsafe { slice::from_raw_parts(f.locator_segments, f.locator_segment_count) };
        for s in raw_segs {
            // SAFETY: Segment valid for the duration of this call.
            segs.push(unsafe { decode_locator_segment_v1_2(s) }?);
        }
    }
    // SAFETY: Optional offset map valid for the duration of this call.
    let offset_map = unsafe { decode_offset_map(f.offset_map) }?;
    Ok(RuntimeRecordField {
        name,
        value,
        locator_segments: segs,
        offset_map,
    })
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

#[allow(unsafe_code)]
unsafe extern "C" fn export_sink_write_cb(
    sink_ctx: *mut c_void,
    ptr: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || (len > 0 && ptr.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `ExportSinkHolder` owned by `NativeExportSession`.
        let holder = unsafe { &mut *sink_ctx.cast::<ExportSinkHolder<'_>>() };
        let bytes = if len == 0 {
            &[][..]
        } else {
            // SAFETY: Plugin guarantees `[ptr, ptr + len)` is readable.
            unsafe { slice::from_raw_parts(ptr, len) }
        };
        if holder.sink.write(bytes).is_ok() {
            ADS_OK
        } else {
            ADS_ERR_RESOURCE_LIMIT
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn export_sink_flush_cb(sink_ctx: *mut c_void) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `ExportSinkHolder` owned by `NativeExportSession`.
        let holder = unsafe { &mut *sink_ctx.cast::<ExportSinkHolder<'_>>() };
        if holder.sink.flush().is_ok() {
            ADS_OK
        } else {
            ADS_ERR_RESOURCE_LIMIT
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn export_sink_check_cancelled_cb(sink_ctx: *mut c_void) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return 0;
        }
        // SAFETY: `sink_ctx` points to live `ExportSinkHolder` owned by `NativeExportSession`.
        let holder = unsafe { &*sink_ctx.cast::<ExportSinkHolder<'_>>() };
        u8::from(holder.sink.is_cancelled())
    }))
    .unwrap_or(1)
}

// ---------------------------------------------------------------------------
// Native v1.4 Connector Instance & Handle (`Trusted NativeInProcess`)
// ---------------------------------------------------------------------------

const MAX_CONNECTOR_BUFFER_RETRIES: usize = 3;
const MAX_CONNECTOR_DETAIL_BYTES: usize = 64 * 1024;
const MAX_CONNECTOR_OPAQUE_KEY_BYTES: usize = 64 * 1024;
const MAX_CONNECTOR_LOCATOR_SLICE_BYTES: usize = 4 * 1024 * 1024;
const MIN_CONNECTOR_WRITE_ETAG_BUF_BYTES: usize = 4 * 1024;
const MAX_CONNECTOR_BACKUP_URI_BYTES: usize = 64 * 1024;

/// Live trusted in-process v1.4 connector plugin instance (`Send + Sync`).
///
/// Teardown order is guaranteed via `Arc<LoadedNativePlugin>`:
/// all [`NativeConnectorHandle`] instances call `close_object` strictly before
/// `LoadedNativePlugin::drop` runs `shutdown(state) -> dlclose`.
pub struct NativeConnectorInstance {
    plugin: Arc<LoadedNativePlugin>,
    ops: AdsConnectorOpsV1,
    capabilities: ConnectorCapabilities,
}

impl fmt::Debug for NativeConnectorInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeConnectorInstance")
            .field("plugin_id", &self.plugin.plugin_id())
            .field("capabilities", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl NativeConnectorInstance {
    /// Loads a verified installed `Connector` module strictly in-process (`Trusted NativeInProcess`).
    ///
    /// Rejects [`NativeTrustOrigin::Untrusted`] with [`PluginError::IsolationPolicyViolation`],
    /// validates v1.4 descriptor/required ops before `init()`, queries `get_capabilities()`, and
    /// validates optional capability-gated callbacks via [`validate_connector_ops_for_capabilities`].
    pub fn load_verified(
        verified: &VerifiedInstalledModule,
        cfg_json: &[u8],
        governor: Arc<MemoryGovernor>,
    ) -> Result<Self, PluginError> {
        if verified.trust_origin == NativeTrustOrigin::Untrusted {
            return Err(PluginError::IsolationPolicyViolation(String::from(
                "connector plugins cannot run in-process when Untrusted",
            )));
        }
        if verified.module.kind != PluginKind::Connector {
            return Err(PluginError::UnsupportedPluginKind(verified.module.kind));
        }
        let loaded = Arc::new(NativeInProcessRuntime::load_verified(
            verified, cfg_json, governor,
        )?);
        Self::from_loaded(loaded)
    }

    /// Loads a native v1.4 connector `cdylib` directly from `library_path` (trusted caller / tests).
    pub fn load_from_path(
        library_path: &Path,
        module_dir: &Path,
        cfg_json: &[u8],
        governor: Arc<MemoryGovernor>,
    ) -> Result<Self, PluginError> {
        let loaded = Arc::new(NativeInProcessRuntime::load_from_path(
            library_path,
            module_dir,
            PluginKind::Connector,
            cfg_json,
            governor,
        )?);
        Self::from_loaded(loaded)
    }

    /// Wraps an already-loaded [`LoadedNativePlugin`] of kind `Connector`, querying
    /// `get_capabilities()` and validating capability-gated optional callbacks.
    #[allow(unsafe_code)]
    pub fn from_loaded(plugin: Arc<LoadedNativePlugin>) -> Result<Self, PluginError> {
        let AdsPluginOpsV1::Connector(ops) = plugin.ops else {
            return Err(PluginError::UnsupportedPluginKind(plugin.kind));
        };
        let get_caps = ops.get_capabilities.ok_or_else(|| {
            PluginError::InvalidDescriptor(String::from(
                "v1.4 connector ops missing required callback 'get_capabilities'",
            ))
        })?;

        let mut raw_caps = MaybeUninit::<AdsConnectorCapabilitiesV1_4>::zeroed();
        // SAFETY: Pre-populating `struct_size` before calling `get_capabilities`.
        unsafe {
            (*raw_caps.as_mut_ptr()).struct_size = ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE;
        }
        // SAFETY: `plugin.state` and `raw_caps` are valid for the duration of `get_capabilities`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            get_caps(plugin.state, raw_caps.as_mut_ptr())
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("connector get_capabilities returned non-OK status"),
            });
        }
        // SAFETY: Plugin returned `ADS_OK` and initialized `raw_caps`.
        let raw_caps = unsafe { raw_caps.assume_init() };
        if raw_caps.struct_size < ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE {
            return Err(PluginError::InvalidStructSize {
                component: "ads_connector_capabilities_v1_4_t",
                found: raw_caps.struct_size,
                min: ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE,
            });
        }

        // Copy URI schemes immediately so we never retain pointers into plugin state past `shutdown`.
        // SAFETY: `uri_schemes_utf8` is valid for the lifetime of `plugin.state`.
        let schemes_str =
            unsafe { decode_utf8_optional(raw_caps.uri_schemes_utf8, raw_caps.uri_schemes_len) }?;
        let uri_schemes = schemes_str
            .map(|s| {
                s.split(';')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        validate_connector_ops_for_capabilities(&ops, raw_caps.cap_flags)?;

        Ok(Self {
            plugin,
            ops,
            capabilities: ConnectorCapabilities {
                cap_flags: raw_caps.cap_flags,
                max_concurrent_opens: raw_caps.max_concurrent_opens,
                uri_schemes,
            },
        })
    }

    /// Returns static connector capabilities copied from `get_capabilities()`.
    #[must_use]
    pub const fn capabilities(&self) -> &ConnectorCapabilities {
        &self.capabilities
    }

    /// Returns the underlying [`LoadedNativePlugin`].
    #[must_use]
    pub const fn plugin(&self) -> &Arc<LoadedNativePlugin> {
        &self.plugin
    }

    /// Invokes v1.4 `test_connection` with bounded `ADS_ERR_BUFFER_TOO_SMALL` retry.
    #[allow(unsafe_code)]
    pub fn test_connection(
        &self,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<String, ConnectorOpError> {
        if !self.capabilities.supports_test_connection() {
            return Err(ConnectorOpError::Unsupported(String::from(
                "connector does not advertise TEST_CONNECTION capability",
            )));
        }
        let test_fn = self.ops.test_connection.ok_or_else(|| {
            ConnectorOpError::Unsupported(String::from("test_connection callback is NULL"))
        })?;

        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.plugin.host_table);
        let mut cancel_state = cancel.map(|cb| BorrowedCancelCtx { cancel: cb });
        let (cancel_ctx, check_cancelled): (
            *mut c_void,
            Option<unsafe extern "C" fn(*mut c_void) -> u8>,
        ) = match cancel_state.as_mut() {
            Some(st) => (
                ptr::from_mut(st).cast::<c_void>(),
                Some(connector_borrowed_cancel_trampoline),
            ),
            None => (ptr::null_mut(), None),
        };

        let bytes = call_mutable_slice_with_retry(
            "test_connection",
            MAX_CONNECTOR_DETAIL_BYTES,
            |out_slice| {
                // SAFETY: All pointers remain valid for the duration of `test_connection`.
                catch_unwind(AssertUnwindSafe(|| unsafe {
                    test_fn(
                        self.plugin.state,
                        host_ptr,
                        cancel_ctx,
                        check_cancelled,
                        out_slice,
                    )
                }))
                .unwrap_or(ADS_ERR_INTERNAL_PANIC)
            },
        )?;
        String::from_utf8(bytes).map_err(|_| {
            ConnectorOpError::InvalidArgument(String::from(
                "test_connection returned non-UTF-8 detail",
            ))
        })
    }

    /// Invokes v1.4 `discover_v2`.
    #[allow(unsafe_code)]
    pub fn discover(
        &self,
        ctx: &ConnectorDiscoverContext,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), ConnectorOpError> {
        let discover_fn = self.ops.discover_v2.ok_or_else(|| {
            ConnectorOpError::InvalidArgument(String::from("connector missing discover_v2"))
        })?;

        let include_json = if ctx.include_globs.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&ctx.include_globs).map_err(|e| {
                ConnectorOpError::InvalidArgument(format!("serialize include_globs: {e}"))
            })?)
        };
        let exclude_json = if ctx.exclude_globs.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&ctx.exclude_globs).map_err(|e| {
                ConnectorOpError::InvalidArgument(format!("serialize exclude_globs: {e}"))
            })?)
        };
        let (inc_ptr, inc_len) = opt_str_ptr(include_json.as_deref());
        let (exc_ptr, exc_len) = opt_str_ptr(exclude_json.as_deref());
        let read_plan_kind = match ctx.read_plan {
            ReadPlan::Full => ADS_READ_PLAN_FULL,
            ReadPlan::FastScan { .. } => ADS_READ_PLAN_FAST_SCAN,
        };
        let raw_ctx = AdsConnectorDiscoverCtxV1_4 {
            struct_size: ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE,
            read_plan_kind,
            max_file_size_bytes: ctx.max_file_size_bytes,
            include_globs_json_utf8: inc_ptr,
            include_globs_json_len: inc_len,
            exclude_globs_json_utf8: exc_ptr,
            exclude_globs_json_len: exc_len,
        };

        let mut cb_state = DiscoverCallbackState {
            cancel,
            emit,
            stopped_by_emit: false,
        };
        #[allow(clippy::cast_possible_truncation)]
        let raw_cb = AdsDiscoverCallbacksV1 {
            struct_size: size_of::<AdsDiscoverCallbacksV1>() as u32,
            reserved: 0,
            ctx: ptr::from_mut(&mut cb_state).cast::<c_void>(),
            on_object: Some(discover_on_object_cb),
            on_skipped: Some(discover_on_skipped_cb),
            on_error: Some(discover_on_error_cb),
            check_cancelled: Some(discover_check_cancelled_cb),
        };
        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.plugin.host_table);

        // SAFETY: `raw_ctx`, `raw_cb`, and `cb_state` remain valid for the duration of `discover_v2`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            discover_fn(
                self.plugin.state,
                host_ptr,
                &raw const raw_ctx,
                &raw const raw_cb,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if cb_state.stopped_by_emit {
            return Ok(());
        }
        if status != ADS_OK {
            return Err(ConnectorOpError::from_status(status, "discover_v2"));
        }
        Ok(())
    }

    /// Invokes v1.4 `open_object_v2`, pinning `cancel_ctx` on the heap inside [`NativeConnectorHandle`]
    /// until after `close_object(state, handle)` returns.
    #[allow(unsafe_code)]
    pub fn open_object(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions,
    ) -> Result<NativeConnectorHandle, ConnectorOpError> {
        let open_fn = self.ops.open_object_v2.ok_or_else(|| {
            ConnectorOpError::InvalidArgument(String::from("connector missing open_object_v2"))
        })?;

        let cancel_box_ptr = match &opts.cancel {
            Some(cb) => Box::into_raw(Box::new(ConnectorCancelBox {
                cancel: Arc::clone(cb),
            })),
            None => ptr::null_mut(),
        };
        let check_cancelled: Option<unsafe extern "C" fn(*mut c_void) -> u8> =
            if cancel_box_ptr.is_null() {
                None
            } else {
                Some(connector_cancel_trampoline)
            };

        let (key_ptr, key_len) = str_ptr(opaque_key);
        let (cur_ptr, cur_len) = opt_non_null_str_ptr(opts.resume_cursor.as_deref());
        let read_plan_kind = match opts.read_plan {
            ReadPlan::Full => ADS_READ_PLAN_FULL,
            ReadPlan::FastScan { .. } => ADS_READ_PLAN_FAST_SCAN,
        };
        let raw_opts = AdsConnectorOpenOptsV1_4 {
            struct_size: ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE,
            mode: opts.mode as u32,
            read_plan_kind,
            reserved: 0,
            fast_scan_max_rows: opts.fast_scan_max_rows,
            fast_scan_max_bytes: opts.fast_scan_max_bytes,
            resume_cursor_utf8: cur_ptr,
            resume_cursor_len: cur_len,
            cancel_ctx: cancel_box_ptr.cast::<c_void>(),
            check_cancelled,
        };
        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.plugin.host_table);
        let mut handle_ptr: *mut c_void = ptr::null_mut();

        // SAFETY: All pointers remain valid for `open_object_v2`; `cancel_box_ptr` lives on the heap
        // and transfers ownership to `NativeConnectorHandle` on `ADS_OK`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            open_fn(
                self.plugin.state,
                host_ptr,
                key_ptr,
                key_len,
                &raw const raw_opts,
                &raw mut handle_ptr,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK || handle_ptr.is_null() {
            if !cancel_box_ptr.is_null() {
                // SAFETY: `open_object_v2` failed, so plugin does not retain `cancel_box_ptr`.
                drop(unsafe { Box::from_raw(cancel_box_ptr) });
            }
            if status != ADS_OK {
                return Err(ConnectorOpError::from_status(status, "open_object_v2"));
            }
            return Err(ConnectorOpError::InvalidArgument(String::from(
                "open_object_v2 returned NULL handle with ADS_OK",
            )));
        }

        Ok(NativeConnectorHandle {
            plugin: Arc::clone(&self.plugin),
            ops: self.ops,
            handle: handle_ptr,
            cancel_box_ptr,
        })
    }

    /// Invokes v1.1 `fetch_locator_slice` with bounded `ADS_ERR_BUFFER_TOO_SMALL` retry.
    #[allow(unsafe_code)]
    pub fn fetch_locator_slice(
        &self,
        uri: &str,
        segments_json: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
        let Some(fetch_fn) = self.ops.fetch_locator_slice else {
            return Ok(None);
        };
        let (uri_ptr, uri_len) = str_ptr(uri);
        let segs_ptr = slice_ptr(segments_json);

        match call_mutable_slice_with_retry(
            "fetch_locator_slice",
            MAX_CONNECTOR_LOCATOR_SLICE_BYTES,
            |out_slice| {
                // SAFETY: All pointers remain valid for `fetch_locator_slice`.
                catch_unwind(AssertUnwindSafe(|| unsafe {
                    fetch_fn(
                        self.plugin.state,
                        uri_ptr,
                        uri_len,
                        segs_ptr,
                        segments_json.len(),
                        out_slice,
                    )
                }))
                .unwrap_or(ADS_ERR_INTERNAL_PANIC)
            },
        ) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(ConnectorOpError::Unsupported(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Invokes v1.4 `write_object` with streaming `reader`, `>= 4 KiB` `new_etag_buf`,
    /// pre-mutation `backup_uri_buf` resize retry, and strict no-retry-after-mutation enforcement.
    #[allow(unsafe_code, clippy::too_many_lines)]
    pub fn write_object(
        &self,
        req: &ConnectorWriteRequest,
        reader: &mut (dyn Read + Send),
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        if !self.capabilities.supports_write_back() {
            return Err(ConnectorOpError::Unsupported(String::from(
                "connector does not advertise WRITE_BACK capability",
            )));
        }
        let write_fn = self.ops.write_object.ok_or_else(|| {
            ConnectorOpError::Unsupported(String::from("write_object callback is NULL"))
        })?;

        let (key_ptr, key_len) = str_ptr(&req.opaque_key);
        let (etag_ptr, etag_len) = opt_non_null_str_ptr(req.expected_etag.as_deref());
        let (ct_ptr, ct_len) = opt_non_null_str_ptr(req.content_type.as_deref());
        let (bext_ptr, bext_len) = opt_non_null_str_ptr(req.backup_ext.as_deref());
        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.plugin.host_table);

        let mut new_etag_buf = vec![0u8; MIN_CONNECTOR_WRITE_ETAG_BUF_BYTES];
        let mut backup_uri_buf = vec![0u8; 4096];

        let mut reader_state = WriteReaderCallbackState {
            reader,
            cancel,
            read_called: false,
            last_error: None,
        };

        for _ in 0..MAX_CONNECTOR_BUFFER_RETRIES {
            let raw_req = AdsConnectorWriteReqV1_4 {
                struct_size: ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE,
                has_expected_mtime_ns: u8::from(req.expected_mtime_ns.is_some()),
                has_expected_size_bytes: u8::from(req.expected_size_bytes.is_some()),
                has_expected_etag: u8::from(req.expected_etag.is_some()),
                has_content_sha256: u8::from(req.content_sha256.is_some()),
                create_backup_copy: u8::from(req.create_backup_copy),
                reserved: [0; 7],
                total_bytes: req.total_bytes,
                expected_size_bytes: req.expected_size_bytes.unwrap_or(0),
                expected_mtime_ns: req.expected_mtime_ns.unwrap_or(0),
                content_sha256: req.content_sha256.unwrap_or([0; 32]),
                opaque_key_utf8: key_ptr,
                opaque_key_len: key_len,
                expected_etag_utf8: etag_ptr,
                expected_etag_len: etag_len,
                content_type_utf8: ct_ptr,
                content_type_len: ct_len,
                backup_ext_utf8: bext_ptr,
                backup_ext_len: bext_len,
                reader_ctx: ptr::from_mut(&mut reader_state).cast::<c_void>(),
                read: Some(write_reader_read_cb),
                check_cancelled: cancel
                    .map(|_| write_reader_cancel_cb as unsafe extern "C" fn(*mut c_void) -> u8),
            };

            let mut raw_out = AdsConnectorWriteResultV1_4 {
                struct_size: ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE,
                has_new_mtime_ns: 0,
                has_new_sha256: 0,
                new_etag_truncated: 0,
                reserved: 0,
                new_size_bytes: 0,
                new_mtime_ns: 0,
                new_etag_buf: AdsMutableSliceV1 {
                    ptr: new_etag_buf.as_mut_ptr(),
                    cap: new_etag_buf.len(),
                    len: 0,
                },
                backup_uri_buf: AdsMutableSliceV1 {
                    ptr: backup_uri_buf.as_mut_ptr(),
                    cap: backup_uri_buf.len(),
                    len: 0,
                },
                new_content_sha256: [0; 32],
            };

            // SAFETY: All pointers remain valid for the duration of `write_object`.
            let status = catch_unwind(AssertUnwindSafe(|| unsafe {
                write_fn(
                    self.plugin.state,
                    host_ptr,
                    &raw const raw_req,
                    &raw mut raw_out,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);

            if status == ADS_ERR_BUFFER_TOO_SMALL {
                // Enforce no-retry-after-mutation: only retry if `read()` was never invoked
                // and a backup copy was requested with a bounded `backup_uri_buf` size.
                if reader_state.read_called || !req.create_backup_copy {
                    return Err(ConnectorOpError::Io(String::from(
                        "write_object violated v1.4 contract by returning BUFFER_TOO_SMALL after read() or without backup copy",
                    )));
                }
                let needed = raw_out.backup_uri_buf.len;
                if needed <= backup_uri_buf.len() || needed > MAX_CONNECTOR_BACKUP_URI_BYTES {
                    return Err(ConnectorOpError::ResourceLimit(format!(
                        "write_object requested invalid backup_uri_buf size {needed} (cap {MAX_CONNECTOR_BACKUP_URI_BYTES})"
                    )));
                }
                backup_uri_buf.resize(needed, 0);
                continue;
            }

            if status != ADS_OK {
                if let Some(err) = reader_state.last_error.take() {
                    return Err(err);
                }
                return Err(ConnectorOpError::from_status(status, "write_object"));
            }

            if raw_out.struct_size < ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE {
                return Err(ConnectorOpError::InvalidArgument(format!(
                    "write_object returned invalid struct_size {}",
                    raw_out.struct_size
                )));
            }
            if raw_out.new_etag_buf.len > new_etag_buf.len()
                || raw_out.backup_uri_buf.len > backup_uri_buf.len()
            {
                return Err(ConnectorOpError::InvalidArgument(String::from(
                    "write_object returned buffer length exceeding capacity",
                )));
            }

            let new_etag = if raw_out.new_etag_buf.len == 0 {
                None
            } else {
                let raw_bytes = &new_etag_buf[..raw_out.new_etag_buf.len];
                match std::str::from_utf8(raw_bytes) {
                    Ok(s) => Some(s.to_owned()),
                    Err(err) if raw_out.new_etag_truncated != 0 && err.error_len().is_none() => {
                        let valid = &raw_bytes[..err.valid_up_to()];
                        if valid.is_empty() {
                            None
                        } else {
                            std::str::from_utf8(valid).ok().map(str::to_owned)
                        }
                    }
                    Err(_) => {
                        return Err(ConnectorOpError::InvalidArgument(String::from(
                            "write_object returned non-UTF-8 new_etag",
                        )));
                    }
                }
            };

            let backup_uri = if raw_out.backup_uri_buf.len == 0 {
                None
            } else {
                Some(
                    std::str::from_utf8(&backup_uri_buf[..raw_out.backup_uri_buf.len])
                        .map(str::to_owned)
                        .map_err(|_| {
                            ConnectorOpError::InvalidArgument(String::from(
                                "write_object returned non-UTF-8 backup_uri",
                            ))
                        })?,
                )
            };

            return Ok(ConnectorWriteResult {
                new_size_bytes: raw_out.new_size_bytes,
                new_etag,
                new_etag_truncated: raw_out.new_etag_truncated != 0,
                new_mtime_ns: (raw_out.has_new_mtime_ns != 0).then_some(raw_out.new_mtime_ns),
                new_sha256: (raw_out.has_new_sha256 != 0).then_some(raw_out.new_content_sha256),
                backup_uri,
            });
        }

        Err(ConnectorOpError::ResourceLimit(String::from(
            "write_object exceeded maximum buffer retry attempts",
        )))
    }

    /// Invokes v1.4 `resolve_uri_to_key` with bounded `ADS_ERR_BUFFER_TOO_SMALL` retry.
    #[allow(unsafe_code)]
    pub fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        let resolve_fn = self.ops.resolve_uri_to_key.ok_or_else(|| {
            ConnectorOpError::InvalidArgument(String::from("connector missing resolve_uri_to_key"))
        })?;
        let (uri_ptr, uri_len) = str_ptr(uri);

        let bytes = call_mutable_slice_with_retry(
            "resolve_uri_to_key",
            MAX_CONNECTOR_OPAQUE_KEY_BYTES,
            |out_slice| {
                // SAFETY: All pointers remain valid for `resolve_uri_to_key`.
                catch_unwind(AssertUnwindSafe(|| unsafe {
                    resolve_fn(self.plugin.state, uri_ptr, uri_len, out_slice)
                }))
                .unwrap_or(ADS_ERR_INTERNAL_PANIC)
            },
        )?;
        String::from_utf8(bytes).map_err(|_| {
            ConnectorOpError::InvalidArgument(String::from(
                "resolve_uri_to_key returned non-UTF-8 opaque key",
            ))
        })
    }
}

impl ConnectorRuntimeBackend for NativeConnectorInstance {
    fn capabilities(&self) -> &ConnectorCapabilities {
        Self::capabilities(self)
    }

    fn supports_fetch_locator_slice(&self) -> bool {
        self.ops.fetch_locator_slice.is_some()
    }

    fn test_connection(
        &self,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<String, ConnectorOpError> {
        Self::test_connection(self, cancel)
    }

    fn discover(
        &self,
        ctx: &ConnectorDiscoverContext,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), ConnectorOpError> {
        Self::discover(self, ctx, cancel, emit)
    }

    fn open_object(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions,
    ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
        Self::open_object(self, opaque_key, opts)
            .map(|h| Box::new(h) as Box<dyn ConnectorRuntimeHandle>)
    }

    fn fetch_locator_slice(
        &self,
        uri: &str,
        segments_json: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
        Self::fetch_locator_slice(self, uri, segments_json)
    }

    fn write_object(
        &self,
        req: &ConnectorWriteRequest,
        reader: &mut (dyn Read + Send),
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        Self::write_object(self, req, reader, cancel)
    }

    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        Self::resolve_uri_to_key(self, uri)
    }
}

/// Open object handle returned by [`NativeConnectorInstance::open_object`].
///
/// # RAII Teardown Ordering
///
/// `Drop::drop` calls `close_object(state, handle)` **before** freeing the heap-pinned
/// `cancel_ctx` box and **before** dropping `Arc<LoadedNativePlugin>` (`shutdown -> dlclose`).
pub struct NativeConnectorHandle {
    plugin: Arc<LoadedNativePlugin>,
    ops: AdsConnectorOpsV1,
    handle: *mut c_void,
    cancel_box_ptr: *mut ConnectorCancelBox,
}

// SAFETY: `read_bytes_at` is required to be thread-safe (`&self`) by the v1.4 C-ABI contract,
// while sequential `read_bytes`, `next_row_batch_v2`, and `get_object_meta` require `&mut self`.
#[allow(unsafe_code)]
unsafe impl Send for NativeConnectorHandle {}
// SAFETY: Same as `Send`.
#[allow(unsafe_code)]
unsafe impl Sync for NativeConnectorHandle {}

impl fmt::Debug for NativeConnectorHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeConnectorHandle")
            .field("plugin_id", &self.plugin.plugin_id())
            .field("has_cancel_ctx", &(!self.cancel_box_ptr.is_null()))
            .finish_non_exhaustive()
    }
}

impl Drop for NativeConnectorHandle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.handle.is_null()
            && let Some(close_fn) = self.ops.close_object
        {
            let h = self.handle;
            self.handle = ptr::null_mut();
            // SAFETY: `self.cancel_box_ptr` and `self.plugin` are still alive until AFTER
            // `close_object` returns.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                close_fn(self.plugin.state, h);
            }));
        }
        if !self.cancel_box_ptr.is_null() {
            let ptr = self.cancel_box_ptr;
            self.cancel_box_ptr = ptr::null_mut();
            // SAFETY: `close_object` has already returned, so plugin will no longer invoke
            // `check_cancelled(cancel_ctx)`; reclaiming heap-pinned `ConnectorCancelBox`.
            drop(unsafe { Box::from_raw(ptr) });
        }
    }
}

impl NativeConnectorHandle {
    /// Captures atomic object metadata from this open handle and copies all strings immediately.
    #[allow(unsafe_code)]
    pub fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
        let meta_fn = self.ops.get_object_meta.ok_or_else(|| {
            ConnectorOpError::InvalidArgument(String::from("connector missing get_object_meta"))
        })?;

        let mut raw = MaybeUninit::<AdsConnectorObjectMetaV1_4>::zeroed();
        // SAFETY: Pre-populating `struct_size` before calling `get_object_meta`.
        unsafe {
            (*raw.as_mut_ptr()).struct_size = ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE;
        }
        // SAFETY: `self.plugin.state`, `self.handle`, and `raw` are valid.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            meta_fn(self.plugin.state, self.handle, raw.as_mut_ptr())
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(ConnectorOpError::from_status(status, "get_object_meta"));
        }
        // SAFETY: Plugin returned `ADS_OK` and initialized `raw`.
        let raw = unsafe { raw.assume_init() };
        if raw.struct_size < ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE {
            return Err(ConnectorOpError::InvalidArgument(format!(
                "get_object_meta returned invalid struct_size {}",
                raw.struct_size
            )));
        }

        // Copy pointers immediately before any subsequent call on `self.handle`.
        // SAFETY: Pointers valid until next call on `self.handle` or `close_object`.
        let etag_or_inode =
            unsafe { decode_utf8_optional(raw.etag_or_inode_utf8, raw.etag_or_inode_len) }
                .map_err(|e| ConnectorOpError::InvalidArgument(e.to_string()))?;
        // SAFETY: Same as above.
        let content_type =
            unsafe { decode_utf8_optional(raw.content_type_utf8, raw.content_type_len) }
                .map_err(|e| ConnectorOpError::InvalidArgument(e.to_string()))?;

        Ok(ConnectorObjectMeta {
            total_len: (raw.has_total_len != 0).then_some(raw.total_len),
            mtime_ns: (raw.has_mtime_ns != 0).then_some(raw.mtime_ns),
            supports_random_access: raw.supports_random_access != 0,
            etag_or_inode,
            content_type,
        })
    }

    /// Invokes v1.4 sequential `read_bytes` (`Ok(0)` at EOF).
    #[allow(unsafe_code)]
    pub fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        let read_fn = self.ops.read_bytes.ok_or_else(|| {
            ConnectorOpError::Unsupported(String::from("connector missing read_bytes"))
        })?;
        if buf.is_empty() {
            return Ok(0);
        }
        let mut out_read: usize = 0;
        // SAFETY: `self.plugin.state`, `self.handle`, `buf`, and `out_read` are valid.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            read_fn(
                self.plugin.state,
                self.handle,
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut out_read,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(ConnectorOpError::from_status(status, "read_bytes"));
        }
        if out_read > buf.len() {
            return Err(ConnectorOpError::InvalidArgument(format!(
                "read_bytes returned {out_read} > buffer len {}",
                buf.len()
            )));
        }
        Ok(out_read)
    }

    /// Invokes v1.4 thread-safe (`&self`) random-access `read_bytes_at`.
    #[allow(unsafe_code)]
    pub fn read_bytes_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        let read_at_fn = self.ops.read_bytes_at.ok_or_else(|| {
            ConnectorOpError::Unsupported(String::from("connector missing read_bytes_at"))
        })?;
        if buf.is_empty() {
            return Ok(0);
        }
        let mut out_read: usize = 0;
        // SAFETY: `read_bytes_at` is required to be thread-safe for `&self` by v1.4 C-ABI.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            read_at_fn(
                self.plugin.state,
                self.handle,
                offset,
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut out_read,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(ConnectorOpError::from_status(status, "read_bytes_at"));
        }
        if out_read > buf.len() {
            return Err(ConnectorOpError::InvalidArgument(format!(
                "read_bytes_at returned {out_read} > buffer len {}",
                buf.len()
            )));
        }
        Ok(out_read)
    }

    /// Invokes v1.4 `next_row_batch_v2`, copying all rows and `cursor_utf8` immediately.
    #[allow(unsafe_code)]
    pub fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
        let next_fn = self.ops.next_row_batch_v2.ok_or_else(|| {
            ConnectorOpError::Unsupported(String::from("connector missing next_row_batch_v2"))
        })?;

        let mut out_rows: *const AdsRecordRowV1_4 = ptr::null();
        let mut out_row_count: usize = 0;
        let mut out_cursor_utf8: *const c_char = ptr::null();
        let mut out_cursor_len: usize = 0;

        // SAFETY: All out-pointers are valid for `next_row_batch_v2`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            next_fn(
                self.plugin.state,
                self.handle,
                &raw mut out_rows,
                &raw mut out_row_count,
                &raw mut out_cursor_utf8,
                &raw mut out_cursor_len,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(ConnectorOpError::from_status(status, "next_row_batch_v2"));
        }

        // Copy cursor before checking `out_row_count == 0` so an empty/filtered page with a
        // cursor advances the checkpoint instead of prematurely terminating the stream.
        // SAFETY: Pointers remain valid until next call on `self.handle` or `close_object`.
        let cursor = unsafe { decode_utf8_optional(out_cursor_utf8, out_cursor_len) }
            .map_err(|e| ConnectorOpError::InvalidArgument(e.to_string()))?;

        if out_row_count == 0 {
            return if cursor.is_some() {
                Ok(Some(ConnectorRecordBatch {
                    rows: Vec::new(),
                    cursor,
                }))
            } else {
                Ok(None)
            };
        }
        if out_rows.is_null() {
            return Err(ConnectorOpError::InvalidArgument(String::from(
                "next_row_batch_v2 returned NULL rows with row_count > 0",
            )));
        }

        // SAFETY: `[out_rows, out_rows + out_row_count)` is valid until next call on `self.handle`.
        let raw_rows = unsafe { slice::from_raw_parts(out_rows, out_row_count) };
        let mut rows = Vec::with_capacity(raw_rows.len());
        for raw_row in raw_rows {
            if raw_row.struct_size < ADS_RECORD_ROW_V1_4_STRUCT_SIZE {
                return Err(ConnectorOpError::InvalidArgument(format!(
                    "next_row_batch_v2 row struct_size {} < {ADS_RECORD_ROW_V1_4_STRUCT_SIZE}",
                    raw_row.struct_size
                )));
            }
            if raw_row.field_count > 0 && raw_row.fields.is_null() {
                return Err(ConnectorOpError::InvalidArgument(String::from(
                    "next_row_batch_v2 row has NULL fields with field_count > 0",
                )));
            }
            let raw_fields = if raw_row.field_count == 0 {
                &[][..]
            } else {
                // SAFETY: `[fields, fields + field_count)` is valid until next call on `self.handle`.
                unsafe { slice::from_raw_parts(raw_row.fields, raw_row.field_count) }
            };
            let mut fields = Vec::with_capacity(raw_fields.len());
            for f in raw_fields {
                // SAFETY: Field pointers valid until next call on `self.handle`.
                let decoded = unsafe { decode_record_field_v1_2(f) }
                    .map_err(|rc| ConnectorOpError::from_status(rc, "decode_record_field_v1_2"))?;
                fields.push(OwnedRecordField {
                    name: decoded.name,
                    value: decoded.value,
                    locator_segments: decoded.locator_segments,
                    offset_map: decoded.offset_map.as_ref().map(convert_offset_map),
                });
            }
            rows.push(fields);
        }

        Ok(Some(ConnectorRecordBatch { rows, cursor }))
    }
}

impl ConnectorRuntimeHandle for NativeConnectorHandle {
    fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
        Self::get_object_meta(self)
    }

    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        Self::read_bytes(self, buf)
    }

    fn read_bytes_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        Self::read_bytes_at(self, offset, buf)
    }

    fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
        Self::next_row_batch(self)
    }
}

// ---------------------------------------------------------------------------
// Connector FFI trampolines
// ---------------------------------------------------------------------------

struct ConnectorCancelBox {
    cancel: Arc<dyn Fn() -> bool + Send + Sync>,
}

struct BorrowedCancelCtx<'a> {
    cancel: &'a (dyn Fn() -> bool + Send + Sync),
}

fn call_mutable_slice_with_retry<F>(
    op_name: &str,
    max_bytes: usize,
    mut call: F,
) -> Result<Vec<u8>, ConnectorOpError>
where
    F: FnMut(&mut AdsMutableSliceV1) -> i32,
{
    let mut buf = vec![0u8; 4096];
    for _ in 0..MAX_CONNECTOR_BUFFER_RETRIES {
        let mut out_slice = AdsMutableSliceV1 {
            ptr: buf.as_mut_ptr(),
            cap: buf.len(),
            len: 0,
        };
        let status = call(&mut out_slice);
        if status == ADS_ERR_BUFFER_TOO_SMALL {
            if out_slice.len <= buf.len() || out_slice.len > max_bytes {
                return Err(ConnectorOpError::ResourceLimit(format!(
                    "{op_name} requested invalid buffer size {} (cap {max_bytes})",
                    out_slice.len
                )));
            }
            buf.resize(out_slice.len, 0);
            continue;
        }
        if status != ADS_OK {
            return Err(ConnectorOpError::from_status(status, op_name));
        }
        if out_slice.len > buf.len() {
            return Err(ConnectorOpError::InvalidArgument(format!(
                "{op_name} returned length {} > buffer cap {}",
                out_slice.len,
                buf.len()
            )));
        }
        buf.truncate(out_slice.len);
        return Ok(buf);
    }
    Err(ConnectorOpError::ResourceLimit(format!(
        "{op_name} exceeded maximum buffer retry attempts"
    )))
}

struct DiscoverCallbackState<'a> {
    cancel: &'a dyn Fn() -> bool,
    emit: &'a mut dyn FnMut(DiscoveryEvent) -> bool,
    stopped_by_emit: bool,
}

struct WriteReaderCallbackState<'a> {
    reader: &'a mut (dyn Read + Send),
    cancel: Option<&'a (dyn Fn() -> bool + Send + Sync)>,
    read_called: bool,
    last_error: Option<ConnectorOpError>,
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_cancel_trampoline(cancel_ctx: *mut c_void) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if cancel_ctx.is_null() {
            return 0;
        }
        // SAFETY: `cancel_ctx` points to heap-pinned `ConnectorCancelBox` owned by `NativeConnectorHandle`.
        let boxed = unsafe { &*cancel_ctx.cast::<ConnectorCancelBox>() };
        u8::from((boxed.cancel)())
    }))
    .unwrap_or(1)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_borrowed_cancel_trampoline(cancel_ctx: *mut c_void) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if cancel_ctx.is_null() {
            return 0;
        }
        // SAFETY: `cancel_ctx` points to live `BorrowedCancelCtx` for the duration of the sync call.
        let st = unsafe { &*cancel_ctx.cast::<BorrowedCancelCtx<'_>>() };
        u8::from((st.cancel)())
    }))
    .unwrap_or(1)
}

#[allow(unsafe_code)]
unsafe extern "C" fn discover_on_object_cb(
    ctx: *mut c_void,
    raw_obj: *const AdsDiscoveredObjectV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() || raw_obj.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `raw_obj` is non-null; read leading `struct_size` header before creating `&AdsDiscoveredObjectV1`.
        let struct_size = unsafe { ptr::read_unaligned(raw_obj.cast::<u32>()) };
        if (struct_size as usize) < size_of::<AdsDiscoveredObjectV1>() {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }
        // SAFETY: `ctx` points to live `DiscoverCallbackState`, `raw_obj` is valid for callback.
        let state = unsafe { &mut *ctx.cast::<DiscoverCallbackState<'_>>() };
        // SAFETY: `raw_obj` is non-null readable with validated `struct_size`.
        let obj = unsafe { &*raw_obj };
        // SAFETY: All strings in `obj` are valid for the duration of `on_object`.
        let Ok(uri) = (unsafe { decode_utf8_required(obj.uri_utf8, obj.uri_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Same as above.
        let Ok(source_id) =
            (unsafe { decode_utf8_required(obj.source_id_utf8, obj.source_id_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Same as above.
        let Ok(file_name) =
            (unsafe { decode_utf8_optional(obj.file_name_utf8, obj.file_name_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Same as above.
        let Ok(extension) =
            (unsafe { decode_utf8_optional(obj.extension_utf8, obj.extension_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Same as above.
        let Ok(mime_hint) =
            (unsafe { decode_utf8_optional(obj.mime_hint_utf8, obj.mime_hint_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Same as above.
        let Ok(opaque_key) =
            (unsafe { decode_utf8_required(obj.opaque_key_utf8, obj.opaque_key_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Same as above.
        let Ok(etag_or_inode) =
            (unsafe { decode_utf8_optional(obj.etag_or_inode_utf8, obj.etag_or_inode_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let mtime_ns = (obj.has_mtime_ns != 0).then_some(obj.mtime_ns);
        let content_sha256 = (obj.has_content_sha256 != 0).then_some(obj.content_sha256);
        let source_fingerprint = (mtime_ns.is_some()
            || etag_or_inode.is_some()
            || content_sha256.is_some())
        .then_some(SourceFingerprint {
            size_bytes: obj.total_bytes,
            mtime_ns,
            etag_or_inode,
            content_sha256,
        });

        let discovered = DiscoveredObject {
            uri,
            source_id,
            file_name,
            extension,
            mime_hint,
            total_bytes: obj.total_bytes,
            source_fingerprint,
            opaque_key,
        };
        if (state.emit)(DiscoveryEvent::Object(discovered)) {
            ADS_OK
        } else {
            state.stopped_by_emit = true;
            ADS_ERR_CANCELLED
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn discover_on_skipped_cb(
    ctx: *mut c_void,
    bytes: u64,
    skip_reason_code: u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `ctx` points to live `DiscoverCallbackState`.
        let state = unsafe { &mut *ctx.cast::<DiscoverCallbackState<'_>>() };
        let reason = map_skip_reason(skip_reason_code);
        if (state.emit)(DiscoveryEvent::SkippedPreScan { bytes, reason }) {
            ADS_OK
        } else {
            state.stopped_by_emit = true;
            ADS_ERR_CANCELLED
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn discover_on_error_cb(
    ctx: *mut c_void,
    uri_utf8: *const c_char,
    uri_len: usize,
    error_kind_code: u32,
    message_utf8: *const c_char,
    message_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `ctx` points to live `DiscoverCallbackState`.
        let state = unsafe { &mut *ctx.cast::<DiscoverCallbackState<'_>>() };
        // SAFETY: Strings valid for callback.
        let Ok(uri) = (unsafe { decode_utf8_required(uri_utf8, uri_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Strings valid for callback.
        let Ok(message) = (unsafe { decode_utf8_required(message_utf8, message_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        let error_kind = match error_kind_code {
            1 => ErrorKind::PermissionDenied,
            2 => ErrorKind::CorruptFormat,
            3 => ErrorKind::QuotaExceeded,
            4 => ErrorKind::StallTimeout,
            5 => ErrorKind::PluginError,
            _ => ErrorKind::Io,
        };
        let ev = DiscoveryEvent::Error {
            uri,
            source_id: String::new(),
            bytes: 0,
            error_kind,
            message,
        };
        if (state.emit)(ev) {
            ADS_OK
        } else {
            state.stopped_by_emit = true;
            ADS_ERR_CANCELLED
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn discover_check_cancelled_cb(ctx: *mut c_void) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return 0;
        }
        // SAFETY: `ctx` points to live `DiscoverCallbackState`.
        let state = unsafe { &*ctx.cast::<DiscoverCallbackState<'_>>() };
        u8::from((state.cancel)())
    }))
    .unwrap_or(1)
}

#[allow(unsafe_code)]
unsafe extern "C" fn write_reader_read_cb(
    reader_ctx: *mut c_void,
    out_buf: *mut u8,
    max_bytes: usize,
    out_read: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_read.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_read` is non-null writable; zero on entry so all error paths leave `*out_read == 0`.
        unsafe { *out_read = 0 };
        if reader_ctx.is_null() || (max_bytes > 0 && out_buf.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `reader_ctx` points to live `WriteReaderCallbackState`.
        let state = unsafe { &mut *reader_ctx.cast::<WriteReaderCallbackState<'_>>() };
        state.read_called = true;
        if let Some(cb) = state.cancel {
            let cancelled = catch_unwind(AssertUnwindSafe(cb)).unwrap_or(true);
            if cancelled {
                state.last_error = Some(ConnectorOpError::Cancelled);
                return ADS_ERR_CANCELLED;
            }
        }
        let buf = if max_bytes == 0 {
            &mut [][..]
        } else {
            // SAFETY: Plugin guarantees `[out_buf, out_buf + max_bytes)` is writable; zero-initialize
            // before creating `&mut [u8]` because C callers may pass uninitialized stack buffers.
            unsafe {
                ptr::write_bytes(out_buf, 0, max_bytes);
                slice::from_raw_parts_mut(out_buf, max_bytes)
            }
        };
        match state.reader.read(buf) {
            Ok(n) if n > max_bytes => {
                state.last_error = Some(ConnectorOpError::Io(format!(
                    "write_reader_read_cb reader returned {n} > max_bytes {max_bytes}"
                )));
                ADS_ERR_IO
            }
            Ok(n) => {
                // SAFETY: `out_read` is non-null writable.
                unsafe { *out_read = n };
                ADS_OK
            }
            Err(err) => {
                state.last_error = Some(ConnectorOpError::Io(err.to_string()));
                ADS_ERR_IO
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn write_reader_cancel_cb(reader_ctx: *mut c_void) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if reader_ctx.is_null() {
            return 0;
        }
        // SAFETY: `reader_ctx` points to live `WriteReaderCallbackState`.
        let state = unsafe { &*reader_ctx.cast::<WriteReaderCallbackState<'_>>() };
        u8::from(state.cancel.is_some_and(|cb| cb()))
    }))
    .unwrap_or(1)
}
