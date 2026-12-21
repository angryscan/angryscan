//! Safe Rust SDK and `export_native_plugin!` macro for Angry Data Scanner `ADS_ABI_V1` (v1.1)
//! native plugins.
//!
//! # Architecture & Safety
//! - `unsafe_code = "deny"` across the crate; `#[allow(unsafe_code)]` is strictly isolated to
//!   [`HostAllocator`] / [`HostLogger`] wrappers and internal C-ABI trampolines guarded by
//!   `std::panic::catch_unwind`.
//! - Zero `tokio`, zero `rayon`, zero internal SQLite.
//! - Supports all 6 `ADS_ABI_V1` v1.1 plugin roles: [`ValidatorPlugin`], [`AnalyzerPlugin`],
//!   [`EnginePlugin`], [`ExtractorPlugin`], [`ConnectorPlugin`], and [`ExporterPlugin`].

#![deny(unsafe_code)]

pub mod error;
mod ffi;
pub mod host;
pub mod traits;

pub use ads_plugin::native_abi::{
    ADS_ABI_MINOR_V1_1, ADS_ABI_MINOR_V1_2, ADS_ABI_MINOR_V1_3, ADS_ABI_V1,
    ADS_ENGINE_MATCH_END_ONLY, ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE, ADS_ENGINE_RULE_STATUS_END_ONLY,
    ADS_ENGINE_RULE_STATUS_REJECTED, ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST, ADS_PLUGIN_KIND_ANALYZER,
    ADS_PLUGIN_KIND_CONNECTOR, ADS_PLUGIN_KIND_ENGINE, ADS_PLUGIN_KIND_EXPORTER,
    ADS_PLUGIN_KIND_EXTRACTOR, ADS_PLUGIN_KIND_VALIDATOR, ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
    AdsAnalyzerOpsV1, AdsConnectorOpsV1, AdsEngineOpsV1, AdsEngineProgramInfoV1, AdsExporterOpsV1,
    AdsExtractorOpsV1, AdsHostApiV1, AdsPluginDescriptorV1, AdsValidatorOpsV1,
};
pub use ads_types::Severity;
pub use ads_validate::Verdict;
pub use error::{
    ADS_ERR_ABI_VERSION, ADS_ERR_BOUNDARY_MISMATCH, ADS_ERR_BUFFER_TOO_SMALL,
    ADS_ERR_DETECTOR_NOT_FOUND, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_INVALID_SIGNATURE, ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_IO, ADS_ERR_NO_BUILTIN_PACK,
    ADS_ERR_PACK_FORMAT, ADS_ERR_PACK_TOO_LARGE, ADS_ERR_RESOURCE_LIMIT,
    ADS_ERR_UNKNOWN_SIGNING_KEY, ADS_ERR_UNSUPPORTED, ADS_ERR_UNSUPPORTED_DIALECT, ADS_OK,
    SdkError, SdkResult,
};
pub use host::{HostAllocator, HostBuffer, HostContext, HostLogger, LogLevel};
pub use traits::{
    AnalyzerPlugin, AntiBombLimits, ChildStream, ChunkInput, ConnectorOpenMode, ConnectorPlugin,
    DiscoverCallbacks, DiscoveredObject, EngineMatch, EnginePlugin, EngineProgramInfo,
    EngineRuleStatus, ExportDistinct, ExportDistinctV2, ExportFinding, ExportFindingV2,
    ExportObject, ExportObjectStatus, ExportObjectV2, ExportSink, ExporterPlugin, ExtractContext,
    ExtractOutcome, ExtractorCapabilities, ExtractorPlugin, ExtractorSink, ExtractorSource,
    ExtractorTierScore, LocatorSegment, MutableSlice, NativePlugin, OffsetMap, OffsetRun,
    OwnedLocatorSegment, OwnedRecordField, OwnedRecordRow, ProbeInfo, ProbeMatch, ReadPlan,
    RecordField, RecordFieldV2, ResolvedLocatorText, SpanFinding, ValidatorPlugin,
};

#[doc(hidden)]
pub mod __private {
    pub use std::ffi::c_char;

    pub use ads_plugin::native_abi::{
        ADS_PLUGIN_KIND_ANALYZER, ADS_PLUGIN_KIND_CONNECTOR, ADS_PLUGIN_KIND_ENGINE,
        ADS_PLUGIN_KIND_EXPORTER, ADS_PLUGIN_KIND_EXTRACTOR, ADS_PLUGIN_KIND_VALIDATOR,
        AdsAnalyzerOpsV1, AdsConnectorOpsV1, AdsEngineOpsV1, AdsExporterOpsV1, AdsExtractorOpsV1,
        AdsHostApiV1, AdsPluginDescriptorV1, AdsValidatorOpsV1,
    };

    pub use crate::ffi::analyzer::{AnalyzerState, analyzer_init_trampoline, analyzer_vtable};
    pub use crate::ffi::connector::connector_vtable;
    pub use crate::ffi::engine::engine_vtable;
    pub use crate::ffi::exporter::exporter_vtable;
    pub use crate::ffi::extractor::{ExtractorState, extractor_init_trampoline, extractor_vtable};
    pub use crate::ffi::validator::validator_vtable;
    pub use crate::ffi::{
        StaticVtable, plugin_init_trampoline, plugin_shutdown_trampoline, write_descriptor,
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ads_export_native_plugin_impl {
    (
        $entry_fn:ident,
        $kind_const:ident,
        $ops_ty:ty,
        $vtable_expr:expr,
        $init_fn:expr,
        $shutdown_fn:expr,
        $id:expr,
        $version:expr,
        $flags:expr
    ) => {
        #[unsafe(no_mangle)]
        #[allow(unsafe_code)]
        pub unsafe extern "C" fn $entry_fn(
            _host: *const $crate::__private::AdsHostApiV1,
            out_desc: *mut $crate::__private::AdsPluginDescriptorV1,
        ) -> i32 {
            const FLAGS: u32 = $flags;
            static OPS: $crate::__private::StaticVtable<$ops_ty> = $vtable_expr;
            static ID_Z: &str = concat!($id, "\0");
            static VERSION_Z: &str = concat!($version, "\0");

            // SAFETY: Forwards host pre-populated `out_desc` contract to `write_descriptor`
            // wrapped in `std::panic::catch_unwind`.
            unsafe {
                $crate::__private::write_descriptor(
                    out_desc,
                    $crate::__private::$kind_const,
                    FLAGS,
                    ID_Z.as_ptr().cast::<$crate::__private::c_char>(),
                    VERSION_Z.as_ptr().cast::<$crate::__private::c_char>(),
                    Some($init_fn),
                    Some($shutdown_fn),
                    OPS.as_void_ptr(),
                )
            }
        }
    };
}

/// Exports a native `ADS_ABI_V1` plugin entrypoint (`ads_plugin_entry_v1` by default, or a custom
/// symbol via `entry: <ident>` for multi-plugin unit tests).
///
/// # Examples
///
/// Canonical `cdylib` / `staticlib` export (`ads_plugin_entry_v1`):
/// ```ignore
/// ads_plugin_sdk::export_native_plugin!(
///     kind: validator,
///     plugin: MyValidator,
///     id: "acme.validator",
///     version: "1.0.0",
/// );
/// ```
///
/// Custom entrypoint symbol for integration tests:
/// ```ignore
/// ads_plugin_sdk::export_native_plugin!(
///     entry: my_validator_entry_v1,
///     kind: validator,
///     plugin: MyValidator,
///     id: "acme.validator",
///     version: "1.0.0",
/// );
/// ```
#[macro_export]
macro_rules! export_native_plugin {
    (
        kind: $kind:ident,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: ads_plugin_entry_v1,
            kind: $kind,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $crate::ADS_ABI_MINOR_V1_1,
        );
    };
    (
        kind: $kind:ident,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: ads_plugin_entry_v1,
            kind: $kind,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $flags,
        );
    };
    (
        entry: $entry_fn:ident,
        kind: $kind:ident,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: $entry_fn,
            kind: $kind,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $crate::ADS_ABI_MINOR_V1_1,
        );
    };
    (
        entry: $entry_fn:ident,
        kind: validator,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::__ads_export_native_plugin_impl!(
            $entry_fn,
            ADS_PLUGIN_KIND_VALIDATOR,
            $crate::__private::AdsValidatorOpsV1,
            $crate::__private::validator_vtable::<$plugin>(),
            $crate::__private::plugin_init_trampoline::<$plugin>,
            $crate::__private::plugin_shutdown_trampoline::<$plugin>,
            $id,
            $version,
            $flags
        );
    };
    (
        entry: $entry_fn:ident,
        kind: Validator,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: $entry_fn,
            kind: validator,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $flags,
        );
    };
    (
        entry: $entry_fn:ident,
        kind: analyzer,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::__ads_export_native_plugin_impl!(
            $entry_fn,
            ADS_PLUGIN_KIND_ANALYZER,
            $crate::__private::AdsAnalyzerOpsV1,
            $crate::__private::analyzer_vtable::<$plugin>(),
            $crate::__private::analyzer_init_trampoline::<$plugin>,
            $crate::__private::plugin_shutdown_trampoline::<$crate::__private::AnalyzerState<$plugin>>,
            $id,
            $version,
            $flags
        );
    };
    (
        entry: $entry_fn:ident,
        kind: Analyzer,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: $entry_fn,
            kind: analyzer,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $flags,
        );
    };
    (
        entry: $entry_fn:ident,
        kind: engine,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::__ads_export_native_plugin_impl!(
            $entry_fn,
            ADS_PLUGIN_KIND_ENGINE,
            $crate::__private::AdsEngineOpsV1,
            $crate::__private::engine_vtable::<$plugin>(),
            $crate::__private::plugin_init_trampoline::<$plugin>,
            $crate::__private::plugin_shutdown_trampoline::<$plugin>,
            $id,
            $version,
            $flags
        );
    };
    (
        entry: $entry_fn:ident,
        kind: Engine,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: $entry_fn,
            kind: engine,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $flags,
        );
    };
    (
        entry: $entry_fn:ident,
        kind: extractor,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::__ads_export_native_plugin_impl!(
            $entry_fn,
            ADS_PLUGIN_KIND_EXTRACTOR,
            $crate::__private::AdsExtractorOpsV1,
            $crate::__private::extractor_vtable::<$plugin>(),
            $crate::__private::extractor_init_trampoline::<$plugin>,
            $crate::__private::plugin_shutdown_trampoline::<$crate::__private::ExtractorState<$plugin>>,
            $id,
            $version,
            $flags
        );
    };
    (
        entry: $entry_fn:ident,
        kind: Extractor,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: $entry_fn,
            kind: extractor,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $flags,
        );
    };
    (
        entry: $entry_fn:ident,
        kind: connector,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::__ads_export_native_plugin_impl!(
            $entry_fn,
            ADS_PLUGIN_KIND_CONNECTOR,
            $crate::__private::AdsConnectorOpsV1,
            $crate::__private::connector_vtable::<$plugin>(),
            $crate::__private::plugin_init_trampoline::<$plugin>,
            $crate::__private::plugin_shutdown_trampoline::<$plugin>,
            $id,
            $version,
            $flags
        );
    };
    (
        entry: $entry_fn:ident,
        kind: Connector,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: $entry_fn,
            kind: connector,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $flags,
        );
    };
    (
        entry: $entry_fn:ident,
        kind: exporter,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::__ads_export_native_plugin_impl!(
            $entry_fn,
            ADS_PLUGIN_KIND_EXPORTER,
            $crate::__private::AdsExporterOpsV1,
            $crate::__private::exporter_vtable::<$plugin>(),
            $crate::__private::plugin_init_trampoline::<$plugin>,
            $crate::__private::plugin_shutdown_trampoline::<$plugin>,
            $id,
            $version,
            $flags
        );
    };
    (
        entry: $entry_fn:ident,
        kind: Exporter,
        plugin: $plugin:ty,
        id: $id:expr,
        version: $version:expr,
        flags: $flags:expr $(,)?
    ) => {
        $crate::export_native_plugin!(
            entry: $entry_fn,
            kind: exporter,
            plugin: $plugin,
            id: $id,
            version: $version,
            flags: $flags,
        );
    };
}
