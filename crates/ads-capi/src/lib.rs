//! Embeddable C11-ABI library for L0 + L1 detection engine (`libangryscan`).
#![allow(clippy::missing_safety_doc)]

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use ads_detect::{
    CalibrationCandidate, DetectError, DetectionPlan, DetectionScratch, PlanOptions, RecordField,
    ScanProfile, ScratchBudget, UserSigBoundary, UserSignature, scan_record_with_candidates,
    scan_record_with_profile, scan_text_with_candidates, scan_text_with_profile,
};
use ads_mask::MaskConfig;
use ads_pack::PackSourceKind;
use ads_types::{DetectorId, Severity};
pub use angryscan_detect::exports::*;
use angryscan_detect::runtime::{
    ADS_CANDIDATE_FLAG_PASSED_THRESHOLD, ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION,
    ADS_ERR_DETECTOR_NOT_FOUND, ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_PACK_FORMAT,
    ADS_ERR_RESOURCE_LIMIT, ADS_ERR_UNSUPPORTED_DIALECT, ADS_FIELD_INDEX_NONE,
    ADS_PACK_SOURCE_BUILTIN, ADS_PACK_SOURCE_EXTERNAL, ADS_PROFILE_BALANCED,
    ADS_PROFILE_HIGH_RECALL, ADS_USER_SIG_BOUNDARY_SUBSTRING, ADS_USER_SIG_BOUNDARY_WHOLE_WORD,
    ADS_USER_SIG_BOUNDARY_WORD_PREFIX, ADS_USER_SIG_CASE_INSENSITIVE, FfiError,
    ads_candidate_view_t, ads_field_t, ads_finding_view_t, ads_mask_config_t, ads_pack_entry_t,
    ads_pack_t, ads_plan_options_t, ads_scan_options_t, ads_slice_t, ads_status_t,
    ads_user_signature_t, ffi_free_box, ffi_guard, map_pack_error, read_input_utf8,
    read_input_utf8_with, write_bytes_out,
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

/// Opaque owned diagnostic calibration candidates vector handle (`ads_candidates_t`).
#[derive(Debug)]
#[allow(non_camel_case_types)]
pub struct ads_candidates_t {
    views: Vec<ads_candidate_view_t>,
}

fn map_detect_error(err: &DetectError) -> FfiError {
    match err {
        DetectError::ScratchLimitExceeded { .. } => {
            FfiError::new(ADS_ERR_RESOURCE_LIMIT, err.to_string())
        }
        DetectError::PlanMismatch { .. }
        | DetectError::InvalidArgument(_)
        | DetectError::InvalidPattern { .. } => FfiError::invalid_arg(err.to_string()),
        DetectError::UnsupportedCapability(_) => {
            FfiError::new(ADS_ERR_UNSUPPORTED_DIALECT, err.to_string())
        }
        DetectError::TooManyDetectors { .. } => FfiError::new(ADS_ERR_PACK_FORMAT, err.to_string()),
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

fn materialize_candidate_views(candidates: &[CalibrationCandidate]) -> Vec<ads_candidate_view_t> {
    candidates
        .iter()
        .map(|c| {
            let mut candidate_flags = 0u32;
            if c.passed_threshold {
                candidate_flags |= ADS_CANDIDATE_FLAG_PASSED_THRESHOLD;
            }
            if c.survived_arbitration {
                candidate_flags |= ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION;
            }
            ads_candidate_view_t {
                detector_id: c.detector_id.as_u16(),
                severity: c.severity.as_u16(),
                confidence_bp: c.confidence_bp,
                _reserved0: 0,
                field_index: c.field_index.unwrap_or(ADS_FIELD_INDEX_NONE),
                flags: c.flags.bits(),
                validator_strength: c.validator_strength.as_u32(),
                candidate_flags,
                start: c.start,
                end: c.end,
                raw_logit: c.raw_logit,
            }
        })
        .collect()
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_plan_new(
    pack: *const ads_pack_t,
    out_plan: *mut *mut ads_plan_t,
) -> ads_status_t {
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

#[allow(unsafe_code)]
unsafe fn read_slice_list(
    ptr: *const ads_slice_t,
    count: usize,
    name: &str,
) -> Result<Vec<String>, FfiError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(FfiError::invalid_arg(format!(
            "{name} pointer is null with non-zero count {count}"
        )));
    }
    // SAFETY: Caller guarantees `ptr` is valid for `count` elements.
    let items = unsafe { std::slice::from_raw_parts(ptr, count) };
    let mut out = Vec::with_capacity(count);
    for (idx, item) in items.iter().enumerate() {
        // SAFETY: Caller guarantees each slice is valid for `item.len` bytes.
        let s = unsafe { read_input_utf8_with(item.ptr, item.len, || format!("{name}[{idx}]"))? };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_mask_config(raw: ads_mask_config_t) -> Result<MaskConfig, FfiError> {
    if raw.strategy == 0 {
        return Ok(MaskConfig::redact('*'));
    }
    MaskConfig::from_raw(raw.strategy, raw.keep_first, raw.keep_last, raw.mask_char)
        .map_err(|e| FfiError::invalid_arg(e.to_string()))
}

#[allow(unsafe_code)]
unsafe fn parse_user_signature(
    idx: usize,
    sig_ptr: *const ads_user_signature_t,
    expected_size: usize,
    stride: usize,
) -> Result<UserSignature, FfiError> {
    // SAFETY: `sig_ptr` is valid and starts with `struct_size`.
    let sig_size = unsafe { std::ptr::addr_of!((*sig_ptr).struct_size).read() };
    if sig_size < expected_size {
        return Err(FfiError::new(
            ADS_ERR_INVALID_STRUCT_SIZE,
            format!(
                "user_signatures[{idx}].struct_size {sig_size} is smaller than required {expected_size}"
            ),
        ));
    }
    if sig_size != stride {
        return Err(FfiError::invalid_arg(format!(
            "user_signatures[{idx}].struct_size {sig_size} does not match array stride {stride}"
        )));
    }
    // SAFETY: `sig_size >= expected_size` and caller guarantees element validity.
    let raw = unsafe { *sig_ptr };
    // SAFETY: Caller guarantees `key_utf8` slice validity.
    let key = unsafe {
        read_input_utf8_with(raw.key_utf8.ptr, raw.key_utf8.len, || {
            format!("user_signatures[{idx}].key_utf8")
        })?
    };
    if key.is_empty() {
        return Err(FfiError::invalid_arg(format!(
            "user_signatures[{idx}].key_utf8 must not be empty"
        )));
    }
    // SAFETY: Caller guarantees `literal_utf8` slice validity.
    let literal = unsafe {
        read_input_utf8_with(raw.literal_utf8.ptr, raw.literal_utf8.len, || {
            format!("user_signatures[{idx}].literal_utf8")
        })?
    };
    if literal.is_empty() {
        return Err(FfiError::invalid_arg(format!(
            "user_signatures[{idx}].literal_utf8 must not be empty"
        )));
    }
    let severity = Severity::from_u16(raw.severity).ok_or_else(|| {
        FfiError::invalid_arg(format!(
            "user_signatures[{idx}].severity {} is invalid",
            raw.severity
        ))
    })?;
    let boundary_mode = match u32::from(raw.boundary_mode) {
        ADS_USER_SIG_BOUNDARY_SUBSTRING => UserSigBoundary::Substring,
        ADS_USER_SIG_BOUNDARY_WORD_PREFIX => UserSigBoundary::WordPrefix,
        ADS_USER_SIG_BOUNDARY_WHOLE_WORD => UserSigBoundary::WholeWord,
        other => {
            return Err(FfiError::invalid_arg(format!(
                "user_signatures[{idx}].boundary_mode {other} is invalid"
            )));
        }
    };
    if (raw.flags & !ADS_USER_SIG_CASE_INSENSITIVE) != 0 {
        return Err(FfiError::invalid_arg(format!(
            "user_signatures[{idx}].flags {:#x} contains unknown bits",
            raw.flags
        )));
    }
    let case_insensitive = (raw.flags & ADS_USER_SIG_CASE_INSENSITIVE) != 0;
    let mask_default = parse_mask_config(raw.mask_cfg)?;
    Ok(UserSignature {
        key: key.to_owned(),
        literal: literal.to_owned(),
        severity,
        boundary_mode,
        case_insensitive,
        mask_default,
    })
}

#[allow(unsafe_code)]
unsafe fn read_user_signatures(
    ptr: *const ads_user_signature_t,
    count: usize,
) -> Result<Vec<UserSignature>, FfiError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(FfiError::invalid_arg(format!(
            "user_signatures pointer is null with non-zero count {count}"
        )));
    }
    let expected_size = std::mem::size_of::<ads_user_signature_t>();
    let align = std::mem::align_of::<ads_user_signature_t>();
    // SAFETY: Caller guarantees `ptr` is valid for at least 1 entry starting with `struct_size`.
    let stride = unsafe { std::ptr::addr_of!((*ptr).struct_size).read() };
    if stride < expected_size {
        return Err(FfiError::new(
            ADS_ERR_INVALID_STRUCT_SIZE,
            format!(
                "user_signatures[0].struct_size {stride} is smaller than required {expected_size}"
            ),
        ));
    }
    if stride % align != 0 {
        return Err(FfiError::invalid_arg(format!(
            "user_signatures[0].struct_size {stride} is not a multiple of alignment {align}"
        )));
    }
    count
        .checked_sub(1)
        .and_then(|n| n.checked_mul(stride))
        .filter(|&bytes| isize::try_from(bytes).is_ok())
        .ok_or_else(|| FfiError::invalid_arg("user_signatures array byte size overflows isize"))?;

    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let byte_offset = idx * stride;
        // SAFETY: `byte_offset <= isize::MAX` and `stride` alignment were validated above.
        let sig_ptr = unsafe { ptr.byte_add(byte_offset) };
        // SAFETY: `sig_ptr` points to element `idx` with validated alignment and stride.
        out.push(unsafe { parse_user_signature(idx, sig_ptr, expected_size, stride)? });
    }
    Ok(out)
}

#[allow(unsafe_code)]
unsafe fn parse_plan_options(options: *const ads_plan_options_t) -> Result<PlanOptions, FfiError> {
    if options.is_null() {
        return Ok(PlanOptions::default());
    }
    // SAFETY: `options` is non-null and starts with `struct_size`.
    let opt_size = unsafe { std::ptr::addr_of!((*options).struct_size).read() };
    let expected_size = std::mem::size_of::<ads_plan_options_t>();
    if opt_size < expected_size {
        return Err(FfiError::new(
            ADS_ERR_INVALID_STRUCT_SIZE,
            format!(
                "ads_plan_options_t.struct_size {opt_size} is smaller than required {expected_size}"
            ),
        ));
    }
    // SAFETY: `options` is non-null and `opt_size >= expected_size`.
    let raw = unsafe { *options };
    // SAFETY: Slice/array pointers and counts validated inside helpers.
    let include_keys =
        unsafe { read_slice_list(raw.include_keys, raw.num_include_keys, "include_keys")? };
    // SAFETY: Slice/array pointers and counts validated inside helpers.
    let exclude_keys =
        unsafe { read_slice_list(raw.exclude_keys, raw.num_exclude_keys, "exclude_keys")? };
    // SAFETY: Slice/array pointers and counts validated inside helpers.
    let include_categories = unsafe {
        read_slice_list(
            raw.include_categories,
            raw.num_include_categories,
            "include_categories",
        )?
    };
    // SAFETY: Slice/array pointers and counts validated inside helpers.
    let include_jurisdictions = unsafe {
        read_slice_list(
            raw.include_jurisdictions,
            raw.num_include_jurisdictions,
            "include_jurisdictions",
        )?
    };
    // SAFETY: Array pointer and count validated inside helper.
    let user_signatures =
        unsafe { read_user_signatures(raw.user_signatures, raw.num_user_signatures)? };

    Ok(PlanOptions {
        include_keys,
        exclude_keys,
        include_categories,
        include_jurisdictions,
        user_signatures,
        user_regexes: Vec::new(),
        user_dictionaries: Vec::new(),
    })
}

#[allow(unsafe_code)]
unsafe fn parse_scan_options(options: *const ads_scan_options_t) -> Result<ScanProfile, FfiError> {
    if options.is_null() {
        return Ok(ScanProfile::Balanced);
    }
    // SAFETY: `options` is non-null and starts with `struct_size`.
    let opt_size = unsafe { std::ptr::addr_of!((*options).struct_size).read() };
    let expected_size = std::mem::size_of::<ads_scan_options_t>();
    if opt_size < expected_size {
        return Err(FfiError::new(
            ADS_ERR_INVALID_STRUCT_SIZE,
            format!(
                "ads_scan_options_t.struct_size {opt_size} is smaller than required {expected_size}"
            ),
        ));
    }
    // SAFETY: `options` is non-null and `opt_size >= expected_size`.
    let raw = unsafe { *options };
    if raw.flags != 0 {
        return Err(FfiError::invalid_arg(format!(
            "ads_scan_options_t.flags must be 0, got {:#x}",
            raw.flags
        )));
    }
    match raw.profile {
        ADS_PROFILE_BALANCED => Ok(ScanProfile::Balanced),
        ADS_PROFILE_HIGH_RECALL => Ok(ScanProfile::HighRecall),
        other => Err(FfiError::invalid_arg(format!(
            "invalid ads_scan_options_t.profile {other}"
        ))),
    }
}

/// Compiles a multi-pack detection plan with optional filtering and dynamic user signatures.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_plan_new_multi(
    entries: *const ads_pack_entry_t,
    num_entries: usize,
    options: *const ads_plan_options_t,
    out_plan: *mut *mut ads_plan_t,
) -> ads_status_t {
    ffi_guard(|| {
        if out_plan.is_null() {
            return Err(FfiError::invalid_arg("out_plan pointer is null"));
        }
        let entry_slice: &[ads_pack_entry_t] = if num_entries == 0 {
            &[]
        } else if entries.is_null() {
            return Err(FfiError::invalid_arg(format!(
                "entries pointer is null with non-zero num_entries {num_entries}"
            )));
        } else {
            // SAFETY: Caller guarantees `entries` is valid for `num_entries` elements.
            unsafe { std::slice::from_raw_parts(entries, num_entries) }
        };

        let mut sources = Vec::with_capacity(entry_slice.len());
        for (idx, entry) in entry_slice.iter().enumerate() {
            if entry.pack.is_null() {
                return Err(FfiError::invalid_arg(format!(
                    "entries[{idx}].pack pointer is null"
                )));
            }
            if entry._reserved != 0 {
                return Err(FfiError::invalid_arg(format!(
                    "entries[{idx}]._reserved must be 0, got {}",
                    entry._reserved
                )));
            }
            let kind = match entry.source_kind {
                ADS_PACK_SOURCE_BUILTIN => PackSourceKind::Builtin,
                ADS_PACK_SOURCE_EXTERNAL => PackSourceKind::External,
                other => {
                    return Err(FfiError::invalid_arg(format!(
                        "entries[{idx}].source_kind {other} is invalid"
                    )));
                }
            };
            // SAFETY: `entry.pack` checked non-null.
            let pack_ref = unsafe { &*entry.pack };
            sources.push((kind, Arc::clone(pack_ref.inner())));
        }

        // SAFETY: Caller upholds `options` contract.
        let plan_options = unsafe { parse_plan_options(options)? };
        let plan =
            DetectionPlan::from_sources_with_options(sources, &BTreeSet::new(), &plan_options)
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
) -> ads_status_t {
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
) -> ads_status_t {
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
) -> ads_status_t {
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
) -> ads_status_t {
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

#[allow(unsafe_code)]
unsafe fn scan_text_impl(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    text: *const u8,
    text_len: usize,
    options: *const ads_scan_options_t,
    out_findings: *mut *mut ads_findings_t,
) -> Result<(), FfiError> {
    if plan.is_null() || scratch.is_null() || out_findings.is_null() {
        return Err(FfiError::invalid_arg(
            "plan, scratch, or out_findings pointer is null",
        ));
    }
    // SAFETY: Caller guarantees `options` validity when non-null.
    let profile = unsafe { parse_scan_options(options)? };
    // SAFETY: Caller guarantees `text` validity for `text_len` bytes.
    let text_str = unsafe { read_input_utf8(text, text_len, "text")? };
    // SAFETY: `plan` checked non-null.
    let plan_ref = unsafe { &*plan };
    // SAFETY: `scratch` checked non-null and not aliased.
    let scratch_ref = unsafe { &mut *scratch };
    let output = scan_text_with_profile(
        &plan_ref.inner,
        &mut scratch_ref.inner,
        text_str,
        profile,
        None,
    )
    .map_err(|e| map_detect_error(&e))?;
    let views = materialize_views(&output.findings);
    let boxed = Box::new(ads_findings_t { views });
    // SAFETY: `out_findings` checked non-null.
    unsafe {
        *out_findings = Box::into_raw(boxed);
    }
    Ok(())
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scan_text(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    text: *const u8,
    text_len: usize,
    out_findings: *mut *mut ads_findings_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe {
            scan_text_impl(
                plan,
                scratch,
                text,
                text_len,
                std::ptr::null(),
                out_findings,
            )
        }
    })
}

/// Scans a UTF-8 text buffer using optional `ads_scan_options_t` (including `ScanProfile`).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scan_text_ex(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    text: *const u8,
    text_len: usize,
    options: *const ads_scan_options_t,
    out_findings: *mut *mut ads_findings_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { scan_text_impl(plan, scratch, text, text_len, options, out_findings) }
    })
}

const STACK_RECORD_FIELDS_CAP: usize = 32;

#[inline]
#[allow(unsafe_code)]
unsafe fn parse_one_record_field<'a>(
    idx: usize,
    field: &ads_field_t,
) -> Result<RecordField<'a>, FfiError> {
    // SAFETY: Caller guarantees `field.name` slice is valid when non-null.
    let name = unsafe {
        read_input_utf8_with(field.name, field.name_len, || format!("fields[{idx}].name"))?
    };
    // SAFETY: Caller guarantees `field.value` slice is valid when non-null.
    let value = unsafe {
        read_input_utf8_with(field.value, field.value_len, || {
            format!("fields[{idx}].value")
        })?
    };
    Ok(RecordField { name, value })
}

#[allow(unsafe_code)]
unsafe fn with_parsed_record_fields<T, F>(
    fields: *const ads_field_t,
    num_fields: usize,
    f: F,
) -> Result<T, FfiError>
where
    F: FnOnce(&[RecordField<'_>]) -> Result<T, FfiError>,
{
    if num_fields == 0 {
        return f(&[]);
    }
    if fields.is_null() {
        return Err(FfiError::invalid_arg(
            "fields pointer is null with non-zero num_fields",
        ));
    }
    // SAFETY: Caller guarantees `fields` is valid for `num_fields` elements.
    let field_slice = unsafe { std::slice::from_raw_parts(fields, num_fields) };

    if num_fields <= STACK_RECORD_FIELDS_CAP {
        let mut stack_fields = [RecordField::default(); STACK_RECORD_FIELDS_CAP];
        for (idx, (slot, raw_field)) in stack_fields[..num_fields]
            .iter_mut()
            .zip(field_slice.iter())
            .enumerate()
        {
            // SAFETY: Caller guarantees each field's `name`/`value` slices are valid.
            *slot = unsafe { parse_one_record_field(idx, raw_field)? };
        }
        f(&stack_fields[..num_fields])
    } else {
        let mut heap_fields = Vec::with_capacity(num_fields);
        for (idx, raw_field) in field_slice.iter().enumerate() {
            // SAFETY: Caller guarantees each field's `name`/`value` slices are valid.
            heap_fields.push(unsafe { parse_one_record_field(idx, raw_field)? });
        }
        f(&heap_fields)
    }
}

#[allow(unsafe_code)]
unsafe fn scan_record_impl(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    fields: *const ads_field_t,
    num_fields: usize,
    options: *const ads_scan_options_t,
    out_findings: *mut *mut ads_findings_t,
) -> Result<(), FfiError> {
    if plan.is_null() || scratch.is_null() || out_findings.is_null() {
        return Err(FfiError::invalid_arg(
            "plan, scratch, or out_findings pointer is null",
        ));
    }
    // SAFETY: Caller guarantees `options` validity when non-null.
    let profile = unsafe { parse_scan_options(options)? };

    // SAFETY: Caller guarantees `fields` validity for `num_fields` entries; `plan` and `scratch`
    // were checked non-null and are distinct handles.
    let output = unsafe {
        with_parsed_record_fields(fields, num_fields, |rec_fields| {
            let plan_ref = &*plan;
            let scratch_ref = &mut *scratch;
            scan_record_with_profile(
                &plan_ref.inner,
                &mut scratch_ref.inner,
                rec_fields,
                profile,
                None,
            )
            .map_err(|e| map_detect_error(&e))
        })?
    };
    let views = materialize_views(&output.findings);
    let boxed = Box::new(ads_findings_t { views });
    // SAFETY: `out_findings` checked non-null.
    unsafe {
        *out_findings = Box::into_raw(boxed);
    }
    Ok(())
}

#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scan_record(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    fields: *const ads_field_t,
    num_fields: usize,
    out_findings: *mut *mut ads_findings_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe {
            scan_record_impl(
                plan,
                scratch,
                fields,
                num_fields,
                std::ptr::null(),
                out_findings,
            )
        }
    })
}

/// Scans named record fields using optional `ads_scan_options_t` (including `ScanProfile`).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scan_record_ex(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    fields: *const ads_field_t,
    num_fields: usize,
    options: *const ads_scan_options_t,
    out_findings: *mut *mut ads_findings_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { scan_record_impl(plan, scratch, fields, num_fields, options, out_findings) }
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
) -> ads_status_t {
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

/// Scans a UTF-8 text buffer and collects all validated calibration candidates (including sub-threshold).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scan_text_candidates(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    text: *const u8,
    text_len: usize,
    options: *const ads_scan_options_t,
    out_candidates: *mut *mut ads_candidates_t,
) -> ads_status_t {
    if !out_candidates.is_null() {
        // SAFETY: `out_candidates` checked non-null; null on error per C-ABI contract.
        unsafe {
            *out_candidates = std::ptr::null_mut();
        }
    }
    ffi_guard(|| {
        if plan.is_null() || scratch.is_null() || out_candidates.is_null() {
            return Err(FfiError::invalid_arg(
                "plan, scratch, or out_candidates pointer is null",
            ));
        }
        // SAFETY: Caller guarantees `options` validity when non-null.
        let profile = unsafe { parse_scan_options(options)? };
        // SAFETY: Caller guarantees `text` validity for `text_len` bytes.
        let text_str = unsafe { read_input_utf8(text, text_len, "text")? };
        // SAFETY: `plan` checked non-null.
        let plan_ref = unsafe { &*plan };
        // SAFETY: `scratch` checked non-null and not aliased.
        let scratch_ref = unsafe { &mut *scratch };
        let output = scan_text_with_candidates(
            &plan_ref.inner,
            &mut scratch_ref.inner,
            text_str,
            profile,
            None,
        )
        .map_err(|e| map_detect_error(&e))?;
        let views = materialize_candidate_views(&output.candidates);
        let boxed = Box::new(ads_candidates_t { views });
        // SAFETY: `out_candidates` checked non-null.
        unsafe {
            *out_candidates = Box::into_raw(boxed);
        }
        Ok(())
    })
}

/// Scans named record fields and collects all validated calibration candidates (including sub-threshold).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_scan_record_candidates(
    plan: *const ads_plan_t,
    scratch: *mut ads_scratch_t,
    fields: *const ads_field_t,
    num_fields: usize,
    options: *const ads_scan_options_t,
    out_candidates: *mut *mut ads_candidates_t,
) -> ads_status_t {
    if !out_candidates.is_null() {
        // SAFETY: `out_candidates` checked non-null; null on error per C-ABI contract.
        unsafe {
            *out_candidates = std::ptr::null_mut();
        }
    }
    ffi_guard(|| {
        if plan.is_null() || scratch.is_null() || out_candidates.is_null() {
            return Err(FfiError::invalid_arg(
                "plan, scratch, or out_candidates pointer is null",
            ));
        }
        // SAFETY: Caller guarantees `options` validity when non-null.
        let profile = unsafe { parse_scan_options(options)? };
        // SAFETY: Caller guarantees `fields` validity for `num_fields` entries; `plan` and
        // `scratch` were checked non-null and are distinct handles.
        let output = unsafe {
            with_parsed_record_fields(fields, num_fields, |rec_fields| {
                let plan_ref = &*plan;
                let scratch_ref = &mut *scratch;
                scan_record_with_candidates(
                    &plan_ref.inner,
                    &mut scratch_ref.inner,
                    rec_fields,
                    profile,
                    None,
                )
                .map_err(|e| map_detect_error(&e))
            })?
        };
        let views = materialize_candidate_views(&output.candidates);
        let boxed = Box::new(ads_candidates_t { views });
        // SAFETY: `out_candidates` checked non-null.
        unsafe {
            *out_candidates = Box::into_raw(boxed);
        }
        Ok(())
    })
}

/// Returns the number of candidates in `candidates` (or `0` if `NULL`).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_candidates_len(candidates: *const ads_candidates_t) -> usize {
    if candidates.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `candidates` checked non-null and expected to come from `ads_scan_*_candidates`.
        let candidates_ref = unsafe { &*candidates };
        candidates_ref.views.len()
    }))
    .unwrap_or(0)
}

/// Copies the `ads_candidate_view_t` at `index` into `out_view`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_candidates_get(
    candidates: *const ads_candidates_t,
    index: usize,
    out_view: *mut ads_candidate_view_t,
) -> ads_status_t {
    ffi_guard(|| {
        if candidates.is_null() || out_view.is_null() {
            return Err(FfiError::invalid_arg(
                "candidates or out_view pointer is null",
            ));
        }
        // SAFETY: `candidates` checked non-null.
        let candidates_ref = unsafe { &*candidates };
        let view = candidates_ref.views.get(index).copied().ok_or_else(|| {
            FfiError::invalid_arg(format!(
                "candidate index {index} out of bounds (len = {})",
                candidates_ref.views.len()
            ))
        })?;
        // SAFETY: `out_view` checked non-null.
        unsafe {
            *out_view = view;
        }
        Ok(())
    })
}

/// Frees an `ads_candidates_t` handle (no-op on `NULL`).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_candidates_free(candidates: *mut ads_candidates_t) {
    // SAFETY: Caller passes null or a pointer returned by `ads_scan_*_candidates`.
    unsafe { ffi_free_box(candidates) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_view_struct_sizes_match_spec() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<ads_finding_view_t>(), 40);
            assert_eq!(std::mem::size_of::<ads_candidate_view_t>(), 48);
        }
    }

    #[test]
    fn map_detect_error_maps_unsupported_capability_to_unsupported_dialect() {
        let ffi_err = map_detect_error(&DetectError::UnsupportedCapability(String::from("pcre2")));
        assert_eq!(ffi_err.status, ADS_ERR_UNSUPPORTED_DIALECT);
        assert!(ffi_err.message.contains("pcre2"));
    }
}
