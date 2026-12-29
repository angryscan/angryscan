//! In-process v1.4/v1.5 `Connector` plugin instance (`NativeConnectorInstance`), handle (`NativeConnectorHandle`), and FFI trampolines.

use std::ffi::{c_char, c_void};
use std::fmt;
use std::io::Read;
use std::mem::{MaybeUninit, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::slice;
use std::sync::Arc;

use ads_extract::OwnedRecordField;
use ads_flow::{DiscoveredObject, DiscoveryEvent};
use ads_mem::MemoryGovernor;
use ads_plugin::{
    ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE, ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE,
    ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE, ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE,
    ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE, ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE,
    ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE, ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE, ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE,
    ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_CANCELLED, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_IO, ADS_OK, ADS_READ_PLAN_FAST_SCAN, ADS_READ_PLAN_FULL,
    ADS_RECORD_ROW_V1_4_STRUCT_SIZE, AdsConnectorCapabilitiesV1_4, AdsConnectorChildEntryV1_5,
    AdsConnectorDiscoverCtxV1_4, AdsConnectorListCallbacksV1_5, AdsConnectorListReqV1_5,
    AdsConnectorObjectMetaV1_4, AdsConnectorOpenOptsV1_4, AdsConnectorOpsV1,
    AdsConnectorWriteReqV1_4, AdsConnectorWriteResultV1_4, AdsDiscoverCallbacksV1,
    AdsDiscoveredObjectV1, AdsHostApiV1, AdsMutableSliceV1, AdsPluginOpsV1, AdsRecordRowV1_4,
    NativeTrustOrigin, PluginError, PluginKind, validate_connector_ops_for_capabilities,
};
use ads_sink::ErrorKind;
use ads_types::{ReadPlan, SourceFingerprint};

use crate::adapters::{
    ConnectorCapabilities, ConnectorChildEntry, ConnectorChildKind, ConnectorDiscoverContext,
    ConnectorHasChildrenHint, ConnectorListPage, ConnectorListRequest, ConnectorObjectMeta,
    ConnectorOpError, ConnectorOpenOptions, ConnectorRecordBatch, ConnectorRuntimeBackend,
    ConnectorRuntimeHandle, ConnectorWriteRequest, ConnectorWriteResult, MAX_LIST_CURSOR_BYTES,
    convert_offset_map, map_skip_reason, validate_and_normalize_list_request,
    validate_and_normalize_selected_roots_with_json,
};
use crate::verify::VerifiedInstalledModule;

use super::codecs::{
    decode_record_field_v1_2, decode_utf8_optional, decode_utf8_required, opt_non_null_str_ptr,
    opt_str_ptr, slice_ptr, str_ptr,
};
use super::library::{LoadedNativePlugin, NativeInProcessRuntime};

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
        let selected_roots_json = if ctx.selected_roots.is_empty() {
            None
        } else {
            if !self.capabilities.supports_multi_root() {
                return Err(ConnectorOpError::Unsupported(String::from(
                    "connector does not advertise MULTI_ROOT capability for selected_roots",
                )));
            }
            let (_, json) = validate_and_normalize_selected_roots_with_json(&ctx.selected_roots)?;
            Some(json)
        };
        let (inc_ptr, inc_len) = opt_str_ptr(include_json.as_deref());
        let (exc_ptr, exc_len) = opt_str_ptr(exclude_json.as_deref());
        let (roots_ptr, roots_len) = opt_str_ptr(selected_roots_json.as_deref());
        let read_plan_kind = match ctx.read_plan {
            ReadPlan::Full => ADS_READ_PLAN_FULL,
            ReadPlan::FastScan { .. } => ADS_READ_PLAN_FAST_SCAN,
        };
        let struct_size = if selected_roots_json.is_some() {
            ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE
        } else {
            ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE
        };
        let raw_ctx = AdsConnectorDiscoverCtxV1_4 {
            struct_size,
            read_plan_kind,
            max_file_size_bytes: ctx.max_file_size_bytes,
            include_globs_json_utf8: inc_ptr,
            include_globs_json_len: inc_len,
            exclude_globs_json_utf8: exc_ptr,
            exclude_globs_json_len: exc_len,
            selected_roots_json_utf8: roots_ptr,
            selected_roots_json_len: roots_len,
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

    /// Invokes v1.5 `list_children` with stack-borrowed cancellation and bounded page collection.
    #[allow(unsafe_code)]
    pub fn list_children(
        &self,
        req: &ConnectorListRequest,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorListPage, ConnectorOpError> {
        if !self.capabilities.supports_list_children() {
            return Err(ConnectorOpError::Unsupported(String::from(
                "connector does not advertise LIST_CHILDREN capability",
            )));
        }
        let list_fn = self.ops.list_children.ok_or_else(|| {
            ConnectorOpError::Unsupported(String::from("list_children callback is NULL"))
        })?;

        let page_size = validate_and_normalize_list_request(req)?;
        if cancel.is_some_and(|cb| cb()) {
            return Err(ConnectorOpError::Cancelled);
        }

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

        let (parent_ptr, parent_len) = opt_str_ptr(req.parent_key.as_deref());
        let (prefix_ptr, prefix_len) = opt_str_ptr(req.prefix_filter.as_deref());
        let (cursor_ptr, cursor_len) = opt_str_ptr(req.cursor.as_deref());

        let raw_req = AdsConnectorListReqV1_5 {
            struct_size: ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE,
            page_size,
            parent_key_utf8: parent_ptr,
            parent_key_len: parent_len,
            prefix_filter_utf8: prefix_ptr,
            prefix_filter_len: prefix_len,
            cursor_utf8: cursor_ptr,
            cursor_len,
            cancel_ctx,
            check_cancelled,
        };

        let mut cb_state = ListChildrenCallbackState {
            entries: Vec::new(),
            max_entries: page_size as usize,
            next_cursor: None,
            truncated: false,
            overflowed: false,
            error: None,
            cancel,
        };
        let raw_cb = AdsConnectorListCallbacksV1_5 {
            struct_size: ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE,
            _reserved: 0,
            ctx: ptr::from_mut(&mut cb_state).cast::<c_void>(),
            on_entry: Some(list_children_on_entry_cb),
            on_page_end: Some(list_children_on_page_end_cb),
        };

        // SAFETY: `raw_req`, `raw_cb`, `cb_state`, and `cancel_state` remain valid for this sync call.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            list_fn(
                self.plugin.state,
                host_ptr,
                &raw const raw_req,
                &raw const raw_cb,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            if let Some(err) = cb_state.error.take() {
                return Err(err);
            }
            return Err(ConnectorOpError::from_status(status, "list_children"));
        }
        if let Some(err) = cb_state.error.take() {
            return Err(err);
        }

        Ok(ConnectorListPage {
            entries: cb_state.entries,
            next_cursor: cb_state.next_cursor,
            truncated: cb_state.truncated,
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

    fn list_children(
        &self,
        req: &ConnectorListRequest,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorListPage, ConnectorOpError> {
        Self::list_children(self, req, cancel)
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

struct ListChildrenCallbackState<'a> {
    entries: Vec<ConnectorChildEntry>,
    max_entries: usize,
    next_cursor: Option<String>,
    truncated: bool,
    overflowed: bool,
    error: Option<ConnectorOpError>,
    cancel: Option<&'a (dyn Fn() -> bool + Send + Sync)>,
}

#[allow(unsafe_code)]
unsafe extern "C" fn list_children_on_entry_cb(
    ctx: *mut c_void,
    raw_entry: *const AdsConnectorChildEntryV1_5,
) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return 0;
        }
        // SAFETY: `ctx` points to live `ListChildrenCallbackState`.
        let state = unsafe { &mut *ctx.cast::<ListChildrenCallbackState<'_>>() };
        if state.error.is_some() {
            return 0;
        }
        if let Some(cb) = state.cancel {
            let cancelled = catch_unwind(AssertUnwindSafe(cb)).unwrap_or(true);
            if cancelled {
                state.error = Some(ConnectorOpError::Cancelled);
                return 0;
            }
        }
        if raw_entry.is_null() {
            state.error = Some(ConnectorOpError::InvalidArgument(String::from(
                "list_children on_entry received NULL entry",
            )));
            return 0;
        }
        // SAFETY: `raw_entry` is non-null; read leading `struct_size` before creating `&`.
        let struct_size = unsafe { ptr::read_unaligned(raw_entry.cast::<u32>()) };
        if struct_size < ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE {
            state.error = Some(ConnectorOpError::InvalidArgument(format!(
                "list_children entry struct_size {struct_size} < {ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE}"
            )));
            return 0;
        }
        if state.entries.len() >= state.max_entries {
            state.truncated = true;
            state.overflowed = true;
            state.next_cursor = None;
            return 0;
        }
        // SAFETY: `raw_entry` is non-null with validated `struct_size`; read unaligned in case
        // the C plugin placed the entry inside a packed or unaligned buffer.
        let entry = unsafe { ptr::read_unaligned(raw_entry) };
        let Some(kind) = ConnectorChildKind::from_u32(entry.entry_kind) else {
            state.error = Some(ConnectorOpError::InvalidArgument(format!(
                "list_children entry has invalid entry_kind {}",
                entry.entry_kind
            )));
            return 0;
        };
        let Some(has_children_hint) = ConnectorHasChildrenHint::from_u8(entry.has_children_hint)
        else {
            state.error = Some(ConnectorOpError::InvalidArgument(format!(
                "list_children entry has invalid has_children_hint {}",
                entry.has_children_hint
            )));
            return 0;
        };
        // SAFETY: Strings in `entry` are valid for the duration of `on_entry`.
        let opaque_key =
            match unsafe { decode_utf8_required(entry.opaque_key_utf8, entry.opaque_key_len) } {
                Ok(s) => s,
                Err(e) => {
                    state.error = Some(ConnectorOpError::InvalidArgument(format!(
                        "list_children entry invalid opaque_key UTF-8: {e}"
                    )));
                    return 0;
                }
            };
        if opaque_key.is_empty() {
            state.error = Some(ConnectorOpError::InvalidArgument(String::from(
                "list_children entry opaque_key must not be empty",
            )));
            return 0;
        }
        // SAFETY: Same as above.
        let display_name =
            match unsafe { decode_utf8_required(entry.display_name_utf8, entry.display_name_len) } {
                Ok(s) => s,
                Err(e) => {
                    state.error = Some(ConnectorOpError::InvalidArgument(format!(
                        "list_children entry invalid display_name UTF-8: {e}"
                    )));
                    return 0;
                }
            };
        if display_name.is_empty() {
            state.error = Some(ConnectorOpError::InvalidArgument(String::from(
                "list_children entry display_name must not be empty",
            )));
            return 0;
        }

        state.entries.push(ConnectorChildEntry {
            kind,
            has_children_hint,
            item_count_hint: (entry.has_item_count_hint != 0).then_some(entry.item_count_hint),
            size_bytes: (entry.has_size_bytes != 0).then_some(entry.size_bytes),
            opaque_key,
            display_name,
        });
        1
    }))
    .unwrap_or(0)
}

#[allow(unsafe_code)]
unsafe extern "C" fn list_children_on_page_end_cb(
    ctx: *mut c_void,
    next_cursor_utf8: *const c_char,
    next_cursor_len: usize,
    truncated: u8,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return;
        }
        // SAFETY: `ctx` points to live `ListChildrenCallbackState`.
        let state = unsafe { &mut *ctx.cast::<ListChildrenCallbackState<'_>>() };
        if state.error.is_some() {
            return;
        }
        if next_cursor_len > MAX_LIST_CURSOR_BYTES {
            state.error = Some(ConnectorOpError::InvalidArgument(format!(
                "list_children next_cursor length {next_cursor_len} exceeds maximum {MAX_LIST_CURSOR_BYTES}"
            )));
            return;
        }
        // SAFETY: `next_cursor_utf8` is valid for the duration of `on_page_end`.
        match unsafe { decode_utf8_optional(next_cursor_utf8, next_cursor_len) } {
            Ok(cursor) => {
                // If entries were dropped due to page_size overflow, do not retain a cursor that
                // would skip past the dropped entries on the next page request.
                if !state.overflowed {
                    state.next_cursor = cursor.filter(|s| !s.is_empty());
                }
                state.truncated |= truncated != 0;
            }
            Err(e) => {
                state.error = Some(ConnectorOpError::InvalidArgument(format!(
                    "list_children next_cursor invalid UTF-8: {e}"
                )));
            }
        }
    }));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    #[allow(unsafe_code)]
    fn list_children_on_entry_handles_unaligned_struct_and_clears_next_cursor_on_overflow() {
        let key = b"hr/2026";
        let name = b"2026";
        let entry = AdsConnectorChildEntryV1_5 {
            struct_size: ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE,
            entry_kind: ads_plugin::ADS_CONNECTOR_CHILD_KIND_DIR,
            has_children_hint: ads_plugin::ADS_CONNECTOR_HAS_CHILDREN_TRUE,
            has_item_count_hint: 1,
            has_size_bytes: 1,
            _reserved0: 0,
            _reserved1: 0,
            item_count_hint: 42,
            size_bytes: 1024,
            opaque_key_utf8: key.as_ptr().cast::<c_char>(),
            opaque_key_len: key.len(),
            display_name_utf8: name.as_ptr().cast::<c_char>(),
            display_name_len: name.len(),
        };

        // Place AdsConnectorChildEntryV1_5 at an intentionally unaligned address (+1 byte).
        let mut raw_buf = vec![
            0u8;
            size_of::<AdsConnectorChildEntryV1_5>()
                + align_of::<AdsConnectorChildEntryV1_5>()
        ];
        let base_addr = raw_buf.as_ptr() as usize;
        let offset =
            usize::from(base_addr.is_multiple_of(align_of::<AdsConnectorChildEntryV1_5>()));
        #[allow(clippy::cast_ptr_alignment)]
        let unaligned_ptr = unsafe {
            raw_buf
                .as_mut_ptr()
                .add(offset)
                .cast::<AdsConnectorChildEntryV1_5>()
        };
        assert_ne!(
            (unaligned_ptr as usize) % align_of::<AdsConnectorChildEntryV1_5>(),
            0,
            "pointer must be unaligned"
        );
        unsafe { ptr::write_unaligned(unaligned_ptr, entry) };

        let mut state = ListChildrenCallbackState {
            entries: Vec::new(),
            max_entries: 1,
            next_cursor: None,
            truncated: false,
            overflowed: false,
            cancel: None,
            error: None,
        };
        let ctx = (&raw mut state).cast::<c_void>();

        // 1. First entry succeeds from an unaligned buffer.
        let keep_going = unsafe { list_children_on_entry_cb(ctx, unaligned_ptr) };
        assert_eq!(keep_going, 1);
        assert!(state.error.is_none());
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].opaque_key, "hr/2026");
        assert_eq!(state.entries[0].display_name, "2026");
        assert_eq!(state.entries[0].item_count_hint, Some(42));
        assert_eq!(state.entries[0].size_bytes, Some(1024));

        // 2. Plugin calls on_page_end with a cursor BEFORE overflowing on_entry.
        let cursor = b"cursor-page-2";
        unsafe {
            list_children_on_page_end_cb(ctx, cursor.as_ptr().cast::<c_char>(), cursor.len(), 0);
        }
        assert_eq!(state.next_cursor.as_deref(), Some("cursor-page-2"));

        // 3. Overflowing on_entry must clear previously set next_cursor and mark truncated/overflowed.
        let keep_going_overflow = unsafe { list_children_on_entry_cb(ctx, unaligned_ptr) };
        assert_eq!(keep_going_overflow, 0);
        assert!(state.truncated);
        assert!(state.overflowed);
        assert_eq!(
            state.next_cursor, None,
            "overflowing on_entry must clear any previously recorded next_cursor"
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn list_children_on_entry_rejects_empty_opaque_key_and_display_name() {
        let non_empty = b"valid";
        let empty = b"";

        // Empty opaque_key
        let bad_key_entry = AdsConnectorChildEntryV1_5 {
            struct_size: ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE,
            entry_kind: ads_plugin::ADS_CONNECTOR_CHILD_KIND_DIR,
            has_children_hint: ads_plugin::ADS_CONNECTOR_HAS_CHILDREN_TRUE,
            has_item_count_hint: 0,
            has_size_bytes: 0,
            _reserved0: 0,
            _reserved1: 0,
            item_count_hint: 0,
            size_bytes: 0,
            opaque_key_utf8: empty.as_ptr().cast::<c_char>(),
            opaque_key_len: 0,
            display_name_utf8: non_empty.as_ptr().cast::<c_char>(),
            display_name_len: non_empty.len(),
        };
        let mut state = ListChildrenCallbackState {
            entries: Vec::new(),
            max_entries: 10,
            next_cursor: None,
            truncated: false,
            overflowed: false,
            cancel: None,
            error: None,
        };
        let keep_going = unsafe {
            list_children_on_entry_cb((&raw mut state).cast::<c_void>(), &raw const bad_key_entry)
        };
        assert_eq!(keep_going, 0);
        assert!(matches!(
            state.error,
            Some(ConnectorOpError::InvalidArgument(_))
        ));
        assert_eq!(state.entries.len(), 0);

        // Empty display_name
        let bad_name_entry = AdsConnectorChildEntryV1_5 {
            opaque_key_utf8: non_empty.as_ptr().cast::<c_char>(),
            opaque_key_len: non_empty.len(),
            display_name_utf8: empty.as_ptr().cast::<c_char>(),
            display_name_len: 0,
            ..bad_key_entry
        };
        let mut state2 = ListChildrenCallbackState {
            entries: Vec::new(),
            max_entries: 10,
            next_cursor: None,
            truncated: false,
            overflowed: false,
            cancel: None,
            error: None,
        };
        let keep_going2 = unsafe {
            list_children_on_entry_cb(
                (&raw mut state2).cast::<c_void>(),
                &raw const bad_name_entry,
            )
        };
        assert_eq!(keep_going2, 0);
        assert!(matches!(
            state2.error,
            Some(ConnectorOpError::InvalidArgument(_))
        ));
        assert_eq!(state2.entries.len(), 0);
    }
}
