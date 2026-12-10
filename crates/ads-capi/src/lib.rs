//! Embeddable C11-ABI library for L0 + L1 detection engine (`libangryscan`).
#![allow(clippy::missing_safety_doc)]

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use ads_detect::{
    DetectError, DetectionPlan, DetectionScratch, RecordField, ScratchBudget, scan_record,
    scan_text,
};
use ads_types::DetectorId;
pub use angryscan_detect::exports::*;
use angryscan_detect::runtime::{
    ADS_ERR_DETECTOR_NOT_FOUND, ADS_ERR_RESOURCE_LIMIT, ADS_FIELD_INDEX_NONE, FfiError,
    ads_field_t, ads_finding_view_t, ads_pack_t, ffi_free_box, ffi_guard, map_pack_error,
    read_input_utf8, write_bytes_out,
};

/// Opaque compiled detection plan handle (`ads_plan_t`).
#[derive(Debug)]
#[allow(non_camel_case_types)]
pub struct ads_plan_t {
    inner: DetectionPlan,
}

/// Opaque per-worker mutable scratch handle (`ads_scratch_t`).
#[derive(Debug)]
#[allow(non_camel_case_types)]
pub struct ads_scratch_t {
    inner: DetectionScratch,
}

/// Opaque owned scan findings vector handle (`ads_findings_t`).
#[derive(Debug)]
#[allow(non_camel_case_types)]
pub struct ads_findings_t {
    views: Vec<ads_finding_view_t>,
}

fn map_detect_error(err: &DetectError) -> FfiError {
    match err {
        DetectError::ScratchLimitExceeded { .. } => {
            FfiError::new(ADS_ERR_RESOURCE_LIMIT, err.to_string())
        }
        DetectError::PlanMismatch { .. } | DetectError::InvalidArgument(_) => {
            FfiError::invalid_arg(err.to_string())
        }
        DetectError::TooManyDetectors { .. } => FfiError::new(
            angryscan_detect::runtime::ADS_ERR_PACK_FORMAT,
            err.to_string(),
        ),
        DetectError::Pack(pack_err) => map_pack_error(pack_err),
    }
}

fn materialize_views(findings: &[ads_detect::Finding]) -> Vec<ads_finding_view_t> {
    findings
        .iter()
        .map(|f| ads_finding_view_t {
            detector_id: f.detector_id.as_u16(),
            severity: f.severity.as_u16(),
            field_index: f.field_index.unwrap_or(ADS_FIELD_INDEX_NONE),
            flags: f.flags.bits(),
            validator_strength: f.validator_strength.as_u32(),
            start: f.start,
            end: f.end,
            confidence_bp: f.confidence_bp,
            _reserved: 0,
        })
        .collect()
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_plan_new(
    pack: *const ads_pack_t,
    out_plan: *mut *mut ads_plan_t,
) -> angryscan_detect::runtime::ads_status_t {
    ffi_guard(|| {
        if pack.is_null() || out_plan.is_null() {
            return Err(FfiError::invalid_arg("pack or out_plan pointer is null"));
        }
        // SAFETY: `pack` checked non-null.
        let pack_ref = unsafe { &*pack };
        let plan = DetectionPlan::from_pack(Arc::clone(pack_ref.inner()), &BTreeSet::new())
            .map_err(|e| map_detect_error(&e))?;
        let boxed = Box::new(ads_plan_t { inner: plan });
        // SAFETY: `out_plan` checked non-null.
        unsafe {
            *out_plan = Box::into_raw(boxed);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_plan_free(plan: *mut ads_plan_t) {
    // SAFETY: Caller passes null or a pointer returned by `ads_plan_new`.
    unsafe { ffi_free_box(plan) };
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_plan_detector_count(
    plan: *const ads_plan_t,
    out_count: *mut usize,
) -> angryscan_detect::runtime::ads_status_t {
    ffi_guard(|| {
        if plan.is_null() || out_count.is_null() {
            return Err(FfiError::invalid_arg("plan or out_count pointer is null"));
        }
        // SAFETY: `plan` checked non-null.
        let plan_ref = unsafe { &*plan };
        // SAFETY: `out_count` checked non-null.
        unsafe {
            *out_count = plan_ref.inner.detector_count();
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_plan_find_detector(
    plan: *const ads_plan_t,
    key_utf8: *const u8,
    key_len: usize,
    out_detector_id: *mut u16,
) -> angryscan_detect::runtime::ads_status_t {
    ffi_guard(|| {
        if plan.is_null() || out_detector_id.is_null() {
            return Err(FfiError::invalid_arg(
                "plan or out_detector_id pointer is null",
            ));
        }
        // SAFETY: `plan` checked non-null.
        let plan_ref = unsafe { &*plan };
        // SAFETY: Caller guarantees `key_utf8` validity for `key_len` bytes.
        let key = unsafe { read_input_utf8(key_utf8, key_len, "key_utf8")? };
        let id = plan_ref.inner.find_detector(key).ok_or_else(|| {
            FfiError::new(
                ADS_ERR_DETECTOR_NOT_FOUND,
                format!("detector '{key}' not found in plan"),
            )
        })?;
        // SAFETY: `out_detector_id` checked non-null.
        unsafe {
            *out_detector_id = id.as_u16();
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_plan_detector_key(
    plan: *const ads_plan_t,
    detector_id: u16,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> angryscan_detect::runtime::ads_status_t {
    ffi_guard(|| {
        if plan.is_null() || out_len.is_null() || (out_buf.is_null() && out_cap > 0) {
            return Err(FfiError::invalid_arg("invalid output buffer or null plan"));
        }
        // SAFETY: `plan` checked non-null.
        let plan_ref = unsafe { &*plan };
        let id = DetectorId::new(detector_id).ok_or_else(|| {
            FfiError::new(
                ADS_ERR_DETECTOR_NOT_FOUND,
                format!("detector_id {detector_id} out of range"),
            )
        })?;
        let key = plan_ref.inner.detector_key(id).ok_or_else(|| {
            FfiError::new(
                ADS_ERR_DETECTOR_NOT_FOUND,
                format!("detector_id {detector_id} not found in plan"),
            )
        })?;
        // SAFETY: Output buffer arguments validated above.
        unsafe { write_bytes_out(key.as_bytes(), out_buf, out_cap, out_len) }
    })
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scratch_new(
    plan: *const ads_plan_t,
    max_bytes: usize,
    out_scratch: *mut *mut ads_scratch_t,
) -> angryscan_detect::runtime::ads_status_t {
    ffi_guard(|| {
        if plan.is_null() || out_scratch.is_null() {
            return Err(FfiError::invalid_arg("plan or out_scratch pointer is null"));
        }
        // SAFETY: `plan` checked non-null.
        let plan_ref = unsafe { &*plan };
        let budget = ScratchBudget::new(max_bytes).map_err(|e| map_detect_error(&e))?;
        let scratch =
            DetectionScratch::new(&plan_ref.inner, budget).map_err(|e| map_detect_error(&e))?;
        let boxed = Box::new(ads_scratch_t { inner: scratch });
        // SAFETY: `out_scratch` checked non-null.
        unsafe {
            *out_scratch = Box::into_raw(boxed);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scratch_free(scratch: *mut ads_scratch_t) {
    // SAFETY: Caller passes null or a pointer returned by `ads_scratch_new`.
    unsafe { ffi_free_box(scratch) };
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scan_text(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    text: *const u8,
    text_len: usize,
    out_findings: *mut *mut ads_findings_t,
) -> angryscan_detect::runtime::ads_status_t {
    ffi_guard(|| {
        if plan.is_null() || scratch.is_null() || out_findings.is_null() {
            return Err(FfiError::invalid_arg(
                "plan, scratch, or out_findings pointer is null",
            ));
        }
        // SAFETY: Caller guarantees `text` validity for `text_len` bytes.
        let text_str = unsafe { read_input_utf8(text, text_len, "text")? };
        // SAFETY: `plan` checked non-null.
        let plan_ref = unsafe { &*plan };
        // SAFETY: `scratch` checked non-null and not aliased.
        let scratch_ref = unsafe { &mut *scratch };
        let output = scan_text(&plan_ref.inner, &mut scratch_ref.inner, text_str, None)
            .map_err(|e| map_detect_error(&e))?;
        let views = materialize_views(&output.findings);
        let boxed = Box::new(ads_findings_t { views });
        // SAFETY: `out_findings` checked non-null.
        unsafe {
            *out_findings = Box::into_raw(boxed);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scan_record(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    fields: *const ads_field_t,
    num_fields: usize,
    out_findings: *mut *mut ads_findings_t,
) -> angryscan_detect::runtime::ads_status_t {
    ffi_guard(|| {
        if plan.is_null() || scratch.is_null() || out_findings.is_null() {
            return Err(FfiError::invalid_arg(
                "plan, scratch, or out_findings pointer is null",
            ));
        }
        let field_slice: &[ads_field_t] = if fields.is_null() {
            if num_fields == 0 {
                &[]
            } else {
                return Err(FfiError::invalid_arg(
                    "fields pointer is null with non-zero num_fields",
                ));
            }
        } else if num_fields == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `fields` is valid for `num_fields` elements.
            unsafe { std::slice::from_raw_parts(fields, num_fields) }
        };

        let mut rec_fields = Vec::with_capacity(field_slice.len());
        for (idx, field) in field_slice.iter().enumerate() {
            // SAFETY: Caller guarantees each field's `name`/`value` slices are valid.
            let name = unsafe {
                read_input_utf8(field.name, field.name_len, &format!("fields[{idx}].name"))?
            };
            // SAFETY: Caller guarantees each field's `value` slice is valid.
            let value = unsafe {
                read_input_utf8(
                    field.value,
                    field.value_len,
                    &format!("fields[{idx}].value"),
                )?
            };
            rec_fields.push(RecordField { name, value });
        }

        // SAFETY: `plan` checked non-null.
        let plan_ref = unsafe { &*plan };
        // SAFETY: `scratch` checked non-null and not aliased.
        let scratch_ref = unsafe { &mut *scratch };
        let output = scan_record(&plan_ref.inner, &mut scratch_ref.inner, &rec_fields, None)
            .map_err(|e| map_detect_error(&e))?;
        let views = materialize_views(&output.findings);
        let boxed = Box::new(ads_findings_t { views });
        // SAFETY: `out_findings` checked non-null.
        unsafe {
            *out_findings = Box::into_raw(boxed);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_findings_len(findings: *const ads_findings_t) -> usize {
    if findings.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `findings` checked non-null and expected to come from `ads_scan_*`.
        let findings_ref = unsafe { &*findings };
        findings_ref.views.len()
    }))
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_findings_get(
    findings: *const ads_findings_t,
    idx: usize,
    out_view: *mut ads_finding_view_t,
) -> angryscan_detect::runtime::ads_status_t {
    ffi_guard(|| {
        if findings.is_null() || out_view.is_null() {
            return Err(FfiError::invalid_arg(
                "findings or out_view pointer is null",
            ));
        }
        // SAFETY: `findings` checked non-null.
        let findings_ref = unsafe { &*findings };
        let view = findings_ref.views.get(idx).copied().ok_or_else(|| {
            FfiError::invalid_arg(format!(
                "finding index {idx} out of bounds (len = {})",
                findings_ref.views.len()
            ))
        })?;
        // SAFETY: `out_view` checked non-null.
        unsafe {
            *out_view = view;
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_findings_free(findings: *mut ads_findings_t) {
    // SAFETY: Caller passes null or a pointer returned by `ads_scan_*`.
    unsafe { ffi_free_box(findings) };
}
