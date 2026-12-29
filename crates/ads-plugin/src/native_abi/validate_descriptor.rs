//! Descriptor header and role-specific operations vtable validation (`v1.0` through `v1.5`).

use std::ffi::c_void;
use std::mem::{MaybeUninit, size_of};
use std::ptr;

use crate::error::PluginError;
use crate::manifest::PluginKind;

use super::analyzer::{ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE, AdsAnalyzerOpsV1};
use super::codec::read_optional_cstr;
#[cfg(doc)]
use super::connector::validate_connector_ops_for_capabilities;
use super::connector::{
    ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE, AdsConnectorOpsV1,
};
use super::engine::{ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE, AdsEngineOpsV1};
use super::exporter::{
    ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE, ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE, AdsExporterOpsV1,
};
use super::extractor::{
    ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE, AdsExtractorOpsV1,
};
use super::types::{
    ADS_ABI_MINOR_V1_1, ADS_ABI_MINOR_V1_3, ADS_ABI_MINOR_V1_4, ADS_ABI_MINOR_V1_5, ADS_ABI_V1,
    ADS_PLUGIN_MIN_V1_STRUCT_SIZE, AdsPluginDescriptorV1,
};
use super::validator::{ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE, AdsValidatorOpsV1};

/// Validated operations vtable for any of the 6 `ADS_ABI_V1` plugin roles.
#[derive(Debug, Clone, Copy)]
pub enum AdsPluginOpsV1 {
    /// Custom candidate validator operations (`ADS_PLUGIN_KIND_VALIDATOR`).
    Validator(AdsValidatorOpsV1),
    /// Batched chunk analyzer operations (`ADS_PLUGIN_KIND_ANALYZER`).
    Analyzer(AdsAnalyzerOpsV1),
    /// Linear scan engine operations (`ADS_PLUGIN_KIND_ENGINE`).
    Engine(AdsEngineOpsV1),
    /// Streaming extractor operations (`ADS_PLUGIN_KIND_EXTRACTOR`).
    Extractor(AdsExtractorOpsV1),
    /// External data source connector operations (`ADS_PLUGIN_KIND_CONNECTOR`).
    Connector(AdsConnectorOpsV1),
    /// External findings/analytics exporter operations (`ADS_PLUGIN_KIND_EXPORTER`).
    Exporter(AdsExporterOpsV1),
}

fn validate_descriptor_header(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<(), PluginError> {
    if desc.abi_version != ADS_ABI_V1 {
        return Err(PluginError::UnsupportedAbiVersion {
            found: desc.abi_version,
            expected: ADS_ABI_V1,
        });
    }
    if desc.struct_size < ADS_PLUGIN_MIN_V1_STRUCT_SIZE {
        return Err(PluginError::InvalidStructSize {
            component: "ads_plugin_descriptor_v1_t",
            found: desc.struct_size,
            min: ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
        });
    }
    if desc.kind != expected_kind.as_c_u32() {
        return Err(PluginError::PluginKindMismatch {
            expected: expected_kind,
            found: desc.kind,
        });
    }
    Ok(())
}

#[allow(unsafe_code)]
unsafe fn read_ops_vtable_stepped<T: Copy>(
    ops_ptr: *const c_void,
    component: &'static str,
    min_size: u32,
    boundaries: &[u32],
) -> Result<T, PluginError> {
    if ops_ptr.is_null() {
        return Err(PluginError::InvalidStructSize {
            component,
            found: 0,
            min: min_size,
        });
    }
    // SAFETY: Caller guarantees non-null `ops_ptr` starts with `uint32_t struct_size` per `ADS_ABI_V1`.
    let ops_size = unsafe { ptr::read_unaligned(ops_ptr.cast::<u32>()) };
    if ops_size < min_size {
        return Err(PluginError::InvalidStructSize {
            component,
            found: ops_size,
            min: min_size,
        });
    }
    let mut out = MaybeUninit::<T>::zeroed();
    // Copy only up to the largest complete ABI boundary `<= ops_size` (never copy a partial
    // tail between boundaries, which would populate `Option<unsafe extern "C" fn>` with a
    // torn pointer).
    let copy_bytes = boundaries
        .iter()
        .copied()
        .filter(|&b| b >= min_size && b <= ops_size && (b as usize) <= size_of::<T>())
        .max()
        .map_or(min_size as usize, |b| b as usize);
    // SAFETY: `ops_ptr` is readable for at least `ops_size` bytes (`>= copy_bytes`), and
    // `copy_bytes <= size_of::<T>()`, leaving any absent or partial trailing fields zeroed (`None`).
    unsafe {
        ptr::copy_nonoverlapping(
            ops_ptr.cast::<u8>(),
            out.as_mut_ptr().cast::<u8>(),
            copy_bytes,
        );
        Ok(out.assume_init())
    }
}

#[allow(unsafe_code)]
unsafe fn read_ops_vtable<T: Copy>(
    ops_ptr: *const c_void,
    component: &'static str,
    min_size: u32,
) -> Result<T, PluginError> {
    #[allow(clippy::cast_possible_truncation)]
    let full_size = size_of::<T>() as u32;
    // SAFETY: Forwarded from caller invariants.
    unsafe { read_ops_vtable_stepped(ops_ptr, component, min_size, &[full_size, min_size]) }
}

const fn require_op(present: bool, component: &'static str, min: u32) -> Result<(), PluginError> {
    if present {
        Ok(())
    } else {
        Err(PluginError::InvalidStructSize {
            component,
            found: 0,
            min,
        })
    }
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_validator_ops(
    ops_ptr: *const c_void,
) -> Result<AdsValidatorOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor*` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsValidatorOpsV1>(
            ops_ptr,
            "ads_validator_ops_v1_t",
            ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    require_op(
        ops.validate_batch.is_some(),
        "ads_validator_ops_v1_t.validate_batch",
        ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
    )?;
    Ok(ops)
}

/// Validates an [`AdsPluginDescriptorV1`] returned by a native `ads_plugin_entry_v1` call.
///
/// # Safety
///
/// If `desc.ops` is non-null and `expected_kind` is [`PluginKind::Validator`], `desc.ops` MUST
/// point to a readable `ads_validator_ops_v1_t`-compatible object with at least
/// `size_of::<u32>()` bytes (and at least `ops_size` bytes when `ops_size >= ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE`)
/// that remains valid for the duration of this call.
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<Option<AdsValidatorOpsV1>, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;

    match expected_kind {
        // SAFETY: Same as function safety contract.
        PluginKind::Validator => unsafe { read_and_validate_validator_ops(desc.ops).map(Some) },
        other => Err(PluginError::UnsupportedPluginKind(other)),
    }
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_analyzer_ops(
    ops_ptr: *const c_void,
) -> Result<AdsAnalyzerOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsAnalyzerOpsV1>(
            ops_ptr,
            "ads_analyzer_ops_v1_t",
            ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (
            ops.analyze_batch.is_some(),
            "ads_analyzer_ops_v1_t.analyze_batch",
        ),
        (
            ops.free_findings.is_some(),
            "ads_analyzer_ops_v1_t.free_findings",
        ),
    ] {
        require_op(present, component, ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_engine_ops(
    ops_ptr: *const c_void,
) -> Result<AdsEngineOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsEngineOpsV1>(
            ops_ptr,
            "ads_engine_ops_v1_t",
            ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (
            ops.compile_rules.is_some(),
            "ads_engine_ops_v1_t.compile_rules",
        ),
        (
            ops.destroy_program.is_some(),
            "ads_engine_ops_v1_t.destroy_program",
        ),
        (ops.new_scratch.is_some(), "ads_engine_ops_v1_t.new_scratch"),
        (
            ops.destroy_scratch.is_some(),
            "ads_engine_ops_v1_t.destroy_scratch",
        ),
        (ops.scan_window.is_some(), "ads_engine_ops_v1_t.scan_window"),
    ] {
        require_op(present, component, ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_extractor_ops(
    ops_ptr: *const c_void,
) -> Result<AdsExtractorOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsExtractorOpsV1>(
            ops_ptr,
            "ads_extractor_ops_v1_t",
            ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (ops.probe.is_some(), "ads_extractor_ops_v1_t.probe"),
        (
            ops.extract_stream.is_some(),
            "ads_extractor_ops_v1_t.extract_stream",
        ),
    ] {
        require_op(present, component, ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_connector_ops(
    ops_ptr: *const c_void,
) -> Result<AdsConnectorOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable_stepped::<AdsConnectorOpsV1>(
            ops_ptr,
            "ads_connector_ops_v1_t",
            ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE,
            &[
                ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE,
                ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
                ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE,
            ],
        )?
    };
    for (present, component) in [
        (ops.discover.is_some(), "ads_connector_ops_v1_t.discover"),
        (
            ops.open_object.is_some(),
            "ads_connector_ops_v1_t.open_object",
        ),
        (
            ops.next_row_batch.is_some(),
            "ads_connector_ops_v1_t.next_row_batch",
        ),
        (
            ops.close_object.is_some(),
            "ads_connector_ops_v1_t.close_object",
        ),
        (
            ops.fetch_locator_slice.is_some(),
            "ads_connector_ops_v1_t.fetch_locator_slice",
        ),
    ] {
        require_op(present, component, ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_exporter_ops(
    ops_ptr: *const c_void,
) -> Result<AdsExporterOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsExporterOpsV1>(
            ops_ptr,
            "ads_exporter_ops_v1_t",
            ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (
            !ops.format_id_utf8.is_null(),
            "ads_exporter_ops_v1_t.format_id_utf8",
        ),
        (
            ops.begin_export.is_some(),
            "ads_exporter_ops_v1_t.begin_export",
        ),
        (
            ops.write_object.is_some(),
            "ads_exporter_ops_v1_t.write_object",
        ),
        (
            ops.write_finding.is_some(),
            "ads_exporter_ops_v1_t.write_finding",
        ),
        (
            ops.write_distinct.is_some(),
            "ads_exporter_ops_v1_t.write_distinct",
        ),
        (
            ops.finish_export.is_some(),
            "ads_exporter_ops_v1_t.finish_export",
        ),
    ] {
        require_op(present, component, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1) plugin roles.
///
/// # Safety
///
/// If `desc.ops` is non-null, `desc.ops` MUST point to a readable role-matching `ads_*_ops_v1_t`
/// object with at least `size_of::<u32>()` bytes (and at least `ops_size` bytes when
/// `ops_size >= ADS_*_OPS_MIN_V1_STRUCT_SIZE`) that remains valid for the duration of this call.
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_1(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<AdsPluginOpsV1, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;

    // SAFETY: Caller guarantees `desc.ops` matches `expected_kind` when non-null.
    unsafe {
        match expected_kind {
            PluginKind::Validator => {
                read_and_validate_validator_ops(desc.ops).map(AdsPluginOpsV1::Validator)
            }
            PluginKind::Analyzer => {
                read_and_validate_analyzer_ops(desc.ops).map(AdsPluginOpsV1::Analyzer)
            }
            PluginKind::Engine => {
                read_and_validate_engine_ops(desc.ops).map(AdsPluginOpsV1::Engine)
            }
            PluginKind::Extractor => {
                read_and_validate_extractor_ops(desc.ops).map(AdsPluginOpsV1::Extractor)
            }
            PluginKind::Connector => {
                read_and_validate_connector_ops(desc.ops).map(AdsPluginOpsV1::Connector)
            }
            PluginKind::Exporter => {
                read_and_validate_exporter_ops(desc.ops).map(AdsPluginOpsV1::Exporter)
            }
        }
    }
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_extractor_ops_v1_2(
    ops_ptr: *const c_void,
) -> Result<AdsExtractorOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_2`.
    let ops = unsafe {
        read_ops_vtable::<AdsExtractorOpsV1>(
            ops_ptr,
            "ads_extractor_ops_v1_t",
            ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    require_op(
        ops.probe.is_some(),
        "ads_extractor_ops_v1_t.probe",
        ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
    )?;
    if ops.struct_size >= ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE {
        for (present, component) in [
            (
                ops.get_capabilities.is_some(),
                "ads_extractor_ops_v1_t.get_capabilities",
            ),
            (
                ops.extract_stream_v2.is_some(),
                "ads_extractor_ops_v1_t.extract_stream_v2",
            ),
        ] {
            require_op(present, component, ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE)?;
        }
    } else {
        require_op(
            ops.extract_stream.is_some(),
            "ads_extractor_ops_v1_t.extract_stream",
            ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
        )?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_exporter_ops_v1_2(
    ops_ptr: *const c_void,
) -> Result<AdsExporterOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_2`.
    let ops = unsafe {
        read_ops_vtable::<AdsExporterOpsV1>(
            ops_ptr,
            "ads_exporter_ops_v1_t",
            ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (
            !ops.format_id_utf8.is_null(),
            "ads_exporter_ops_v1_t.format_id_utf8",
        ),
        (
            ops.finish_export.is_some(),
            "ads_exporter_ops_v1_t.finish_export",
        ),
    ] {
        require_op(present, component, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    if ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE {
        for (present, component) in [
            (
                ops.begin_export_v2.is_some(),
                "ads_exporter_ops_v1_t.begin_export_v2",
            ),
            (
                ops.write_object_v2.is_some(),
                "ads_exporter_ops_v1_t.write_object_v2",
            ),
            (
                ops.write_finding_v2.is_some(),
                "ads_exporter_ops_v1_t.write_finding_v2",
            ),
            (
                ops.write_distinct_v2.is_some(),
                "ads_exporter_ops_v1_t.write_distinct_v2",
            ),
            (
                ops.abort_export.is_some(),
                "ads_exporter_ops_v1_t.abort_export",
            ),
        ] {
            require_op(present, component, ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE)?;
        }
    } else {
        for (present, component) in [
            (
                ops.begin_export.is_some(),
                "ads_exporter_ops_v1_t.begin_export",
            ),
            (
                ops.write_object.is_some(),
                "ads_exporter_ops_v1_t.write_object",
            ),
            (
                ops.write_finding.is_some(),
                "ads_exporter_ops_v1_t.write_finding",
            ),
            (
                ops.write_distinct.is_some(),
                "ads_exporter_ops_v1_t.write_distinct",
            ),
        ] {
            require_op(present, component, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE)?;
        }
    }
    Ok(ops)
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1 and additive v1.2) plugin roles.
///
/// Accepts both v1.1 ops tables (`struct_size >= ADS_*_OPS_MIN_V1_STRUCT_SIZE`) and v1.2 ops
/// tables (`struct_size >= ADS_*_OPS_V1_2_STRUCT_SIZE`), validating v1.2 required callbacks when
/// a v1.2 ops table is advertised.
///
/// # Safety
///
/// Same safety invariants as [`validate_plugin_descriptor_v1_1`].
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_2(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<AdsPluginOpsV1, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;

    // SAFETY: Caller guarantees `desc.ops` matches `expected_kind` when non-null.
    unsafe {
        match expected_kind {
            PluginKind::Validator => {
                read_and_validate_validator_ops(desc.ops).map(AdsPluginOpsV1::Validator)
            }
            PluginKind::Analyzer => {
                read_and_validate_analyzer_ops(desc.ops).map(AdsPluginOpsV1::Analyzer)
            }
            PluginKind::Engine => {
                read_and_validate_engine_ops(desc.ops).map(AdsPluginOpsV1::Engine)
            }
            PluginKind::Connector => {
                read_and_validate_connector_ops(desc.ops).map(AdsPluginOpsV1::Connector)
            }
            PluginKind::Extractor => {
                read_and_validate_extractor_ops_v1_2(desc.ops).map(AdsPluginOpsV1::Extractor)
            }
            PluginKind::Exporter => {
                read_and_validate_exporter_ops_v1_2(desc.ops).map(AdsPluginOpsV1::Exporter)
            }
        }
    }
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1, v1.2, and additive v1.3)
/// plugin roles.
///
/// Requires `desc.flags` (`abi_minor`) to be in `ADS_ABI_MINOR_V1_1..=ADS_ABI_MINOR_V1_3`.
/// For [`PluginKind::Engine`], accepts both v1.1 5-callback ops tables
/// (`struct_size >= ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE`, zero-initializing v1.3 tail fields to
/// `None`) and v1.3 7-callback ops tables (`struct_size >= ADS_ENGINE_OPS_V1_3_STRUCT_SIZE`).
///
/// # Safety
///
/// Same safety invariants as [`validate_plugin_descriptor_v1_1`].
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_3(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<AdsPluginOpsV1, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;
    if desc.flags < ADS_ABI_MINOR_V1_1 || desc.flags > ADS_ABI_MINOR_V1_3 {
        return Err(PluginError::UnsupportedAbiVersion {
            found: desc.flags,
            expected: ADS_ABI_MINOR_V1_3,
        });
    }

    // SAFETY: Caller guarantees `desc.ops` matches `expected_kind` when non-null.
    unsafe { validate_plugin_descriptor_v1_2(desc, expected_kind) }
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_connector_ops_v1_4(
    desc: &AdsPluginDescriptorV1,
) -> Result<AdsConnectorOpsV1, PluginError> {
    if desc.ops.is_null() {
        return Err(PluginError::InvalidStructSize {
            component: "ads_connector_ops_v1_t",
            found: 0,
            min: ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        });
    }
    // SAFETY: Caller guarantees non-null `desc.ops` begins with `uint32_t struct_size`.
    let ops_size = unsafe { ptr::read_unaligned(desc.ops.cast::<u32>()) };
    if ops_size < ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE {
        return Err(PluginError::InvalidStructSize {
            component: "ads_connector_ops_v1_t",
            found: ops_size,
            min: ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        });
    }
    if ops_size < ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE {
        // SAFETY: Caller guarantees non-null `desc.id_utf8` is a NUL-terminated C string.
        let plugin_id = unsafe { read_optional_cstr(desc.id_utf8) }
            .unwrap_or_else(|| String::from("<unknown>"));
        return Err(PluginError::ConnectorAbiTooOld {
            plugin_id,
            found_struct_size: ops_size,
            required_struct_size: ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        });
    }

    // SAFETY: `ops_size >= ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE`; stepped copy preserves all 10
    // v1.4 callbacks for v1.4 plugins while leaving `list_children = None` unless `ops_size >= V1_5`.
    let ops = unsafe {
        read_ops_vtable_stepped::<AdsConnectorOpsV1>(
            desc.ops,
            "ads_connector_ops_v1_t",
            ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
            &[
                ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE,
                ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
            ],
        )?
    };

    for (present, name) in [
        (ops.close_object.is_some(), "close_object"),
        (ops.get_capabilities.is_some(), "get_capabilities"),
        (ops.discover_v2.is_some(), "discover_v2"),
        (ops.open_object_v2.is_some(), "open_object_v2"),
        (ops.get_object_meta.is_some(), "get_object_meta"),
        (ops.resolve_uri_to_key.is_some(), "resolve_uri_to_key"),
    ] {
        if !present {
            return Err(PluginError::InvalidDescriptor(format!(
                "v1.4 connector ops missing required callback '{name}'"
            )));
        }
    }

    Ok(ops)
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1–v1.4) plugin roles.
///
/// Requires `desc.flags` (`abi_minor`) to be in `ADS_ABI_MINOR_V1_1..=ADS_ABI_MINOR_V1_4`.
/// - For [`PluginKind::Connector`]: requires `ops.struct_size >= ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE`
///   (returning [`PluginError::ConnectorAbiTooOld`] for older v1.1 connectors) and non-null
///   always-required callbacks (`close_object`, `get_capabilities`, `discover_v2`, `open_object_v2`,
///   `get_object_meta`, `resolve_uri_to_key`), returning [`PluginError::InvalidDescriptor`] if any
///   required callback is null. Optional callbacks gated by `cap_flags` are validated post-`init`
///   via [`validate_connector_ops_for_capabilities`].
/// - For all other 5 roles: preserves full v1.1–v1.3 compatibility.
///
/// # Safety
///
/// Same safety invariants as [`validate_plugin_descriptor_v1_1`].
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_4(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<AdsPluginOpsV1, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;
    if desc.flags < ADS_ABI_MINOR_V1_1 || desc.flags > ADS_ABI_MINOR_V1_4 {
        return Err(PluginError::UnsupportedAbiVersion {
            found: desc.flags,
            expected: ADS_ABI_MINOR_V1_4,
        });
    }

    if expected_kind == PluginKind::Connector {
        // SAFETY: Caller guarantees `desc.ops` matches `PluginKind::Connector` when non-null.
        return unsafe {
            read_and_validate_connector_ops_v1_4(desc).map(AdsPluginOpsV1::Connector)
        };
    }

    // SAFETY: Caller guarantees `desc.ops` matches `expected_kind` when non-null.
    unsafe { validate_plugin_descriptor_v1_2(desc, expected_kind) }
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1–v1.5) plugin roles.
///
/// Requires `desc.flags` (`abi_minor`) to be in `ADS_ABI_MINOR_V1_1..=ADS_ABI_MINOR_V1_5`.
/// - For [`PluginKind::Connector`]: requires `ops.struct_size >= ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE`
///   (returning [`PluginError::ConnectorAbiTooOld`] for older v1.1 connectors), performs stepped
///   vtable copying (`V1_5 -> V1_4`) so v1.4 plugins preserve all 10 v1.4 callbacks with
///   `list_children = None`, and verifies all 6 always-required callbacks. Optional capability-gated
///   callbacks (including `list_children` for `ADS_CONNECTOR_CAP_LIST_CHILDREN`) are validated
///   post-`init` via [`validate_connector_ops_for_capabilities`].
/// - For all other 5 roles: preserves full v1.1–v1.5 compatibility.
///
/// # Safety
///
/// Same safety invariants as [`validate_plugin_descriptor_v1_1`].
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_5(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<AdsPluginOpsV1, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;
    if desc.flags < ADS_ABI_MINOR_V1_1 || desc.flags > ADS_ABI_MINOR_V1_5 {
        return Err(PluginError::UnsupportedAbiVersion {
            found: desc.flags,
            expected: ADS_ABI_MINOR_V1_5,
        });
    }

    if expected_kind == PluginKind::Connector {
        // SAFETY: Caller guarantees `desc.ops` matches `PluginKind::Connector` when non-null.
        return unsafe {
            read_and_validate_connector_ops_v1_4(desc).map(AdsPluginOpsV1::Connector)
        };
    }

    // SAFETY: Caller guarantees `desc.ops` matches `expected_kind` when non-null.
    unsafe { validate_plugin_descriptor_v1_2(desc, expected_kind) }
}
