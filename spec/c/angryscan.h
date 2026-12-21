#ifndef ANGRYSCAN_H
#define ANGRYSCAN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef ADS_COMMON_TYPES_DEFINED
#define ADS_COMMON_TYPES_DEFINED

typedef int32_t ads_status_t;

enum {
    ADS_OK = 0,
    ADS_ERR_INVALID_ARGUMENT = 1,
    ADS_ERR_BUFFER_TOO_SMALL = 2,
    ADS_ERR_INVALID_SIGNATURE = 3,
    ADS_ERR_UNKNOWN_SIGNING_KEY = 4,
    ADS_ERR_PACK_FORMAT = 5,
    ADS_ERR_PACK_TOO_LARGE = 6,
    ADS_ERR_NO_BUILTIN_PACK = 7,
    ADS_ERR_DETECTOR_NOT_FOUND = 8,
    ADS_ERR_BOUNDARY_MISMATCH = 9,
    ADS_ERR_UNSUPPORTED_DIALECT = 10,
    ADS_ERR_IO = 11,
    ADS_ERR_RESOURCE_LIMIT = 12,
    ADS_ERR_ABI_VERSION = 13,
    ADS_ERR_INVALID_STRUCT_SIZE = 14,
    ADS_ERR_UNSUPPORTED = 15,
    ADS_ERR_PRECONDITION_FAILED = 16,
    ADS_ERR_PERMISSION_DENIED = 17,
    ADS_ERR_CANCELLED = 18,
    ADS_ERR_NOT_FOUND = 19,
    ADS_ERR_AUTH_FAILED = 20,
    ADS_ERR_LOCKED = 21,
    ADS_ERR_ALREADY_EXISTS = 22,
    ADS_ERR_CURSOR_INVALID = 23,
    ADS_ERR_INTERNAL_PANIC = 255
};

typedef struct ads_slice_t {
    const uint8_t* ptr;
    size_t len;
} ads_slice_t;

enum {
    ADS_VERDICT_FAIL = 0,
    ADS_VERDICT_PASS = 1,
    ADS_VERDICT_UNKNOWN = 2
};

#endif /* ADS_COMMON_TYPES_DEFINED */

typedef struct ads_pack_t ads_pack_t;
typedef struct ads_plan_t ads_plan_t;
typedef struct ads_scratch_t ads_scratch_t;
typedef struct ads_findings_t ads_findings_t;
typedef struct ads_candidates_t ads_candidates_t;

typedef struct ads_pubkey_t {
    uint8_t bytes[32];
} ads_pubkey_t;

enum {
    ADS_DIALECT_RUST_REGEX = 1,
    ADS_DIALECT_VECTORSCAN = 2,
    ADS_DIALECT_RE2 = 3,
    ADS_DIALECT_PCRE2 = 4,
    ADS_DIALECT_POSTGRESQL = 5,
    ADS_DIALECT_CLICKHOUSE = 6
};

enum {
    ADS_MASK_REDACT = 1,
    ADS_MASK_KEEP_FIRST = 2,
    ADS_MASK_KEEP_LAST = 3,
    ADS_MASK_PRESERVE_FORMAT = 4,
    ADS_MASK_REDACT_LABEL = 5
};

typedef struct ads_mask_config_t {
    uint32_t strategy;
    uint32_t keep_first;
    uint32_t keep_last;
    uint32_t mask_char;
} ads_mask_config_t;

enum {
    ADS_STRENGTH_NONE = 0,
    ADS_STRENGTH_STRUCTURAL = 1,
    ADS_STRENGTH_CHECKSUM_CRYPTO = 2
};

typedef struct ads_verdict_result_t {
    uint32_t verdict;
    uint32_t strength;
} ads_verdict_result_t;

enum {
    ADS_BOUNDARY_NONE = 0,
    ADS_BOUNDARY_DIGIT = 1,
    ADS_BOUNDARY_ALNUM = 2,
    ADS_BOUNDARY_WORD_ASCII = 3,
    ADS_BOUNDARY_WORD_UNICODE = 4,
    ADS_BOUNDARY_CUSTOM = 5
};

typedef struct ads_exported_meta_t {
    uint32_t left_boundary_kind;
    uint32_t right_boundary_kind;
    uint32_t max_match_bytes;
} ads_exported_meta_t;

enum {
    ADS_SEVERITY_LOW = 1,
    ADS_SEVERITY_MEDIUM = 2,
    ADS_SEVERITY_HIGH = 3,
    ADS_SEVERITY_CRITICAL = 4
};

#define ADS_FLAG_UNVERIFIED_PLUGIN_ERROR (1u << 0)
#define ADS_FIELD_INDEX_NONE UINT32_MAX
#define ADS_REFINE_TRIM_WRAPPER (1u << 0)
#define ADS_SCRATCH_MIN_BYTES ((size_t)4096u)
#define ADS_CANDIDATE_FLAG_PASSED_THRESHOLD (1u << 0)
#define ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION (1u << 1)

enum {
    ADS_TRUST_REPLACE_BUILTIN = 0,
    ADS_TRUST_INCLUDE_BUILTIN = 1
};

enum {
    ADS_PROFILE_BALANCED = 0,
    ADS_PROFILE_HIGH_RECALL = 1
};

enum {
    ADS_PACK_SOURCE_BUILTIN = 0,
    ADS_PACK_SOURCE_EXTERNAL = 1
};

enum {
    ADS_USER_SIG_BOUNDARY_SUBSTRING = 0,
    ADS_USER_SIG_BOUNDARY_WORD_PREFIX = 1,
    ADS_USER_SIG_BOUNDARY_WHOLE_WORD = 2
};

#define ADS_USER_SIG_CASE_INSENSITIVE (1u << 0)
#define ADS_META_REQUIRES_CONTEXT     (1u << 0)

typedef struct ads_detector_meta_t {
    size_t struct_size;
    uint16_t severity;
    uint16_t _reserved;
    uint32_t flags;                /* bitmask: ADS_META_REQUIRES_CONTEXT */
    ads_slice_t category_utf8;     /* borrowed from ads_pack_t until ads_pack_free */
    ads_slice_t jurisdiction_utf8; /* borrowed from ads_pack_t until ads_pack_free */
} ads_detector_meta_t;

typedef struct ads_user_signature_t {
    size_t struct_size;
    ads_slice_t key_utf8;          /* non-empty key; duplicate/collision with pack -> ADS_ERR_INVALID_ARGUMENT */
    ads_slice_t literal_utf8;      /* non-empty UTF-8 literal */
    uint16_t severity;             /* ADS_SEVERITY_LOW..CRITICAL */
    uint16_t boundary_mode;        /* ADS_USER_SIG_BOUNDARY_* */
    uint32_t flags;                /* ADS_USER_SIG_CASE_INSENSITIVE */
    ads_mask_config_t mask_cfg;    /* strategy == 0 -> default ADS_MASK_REDACT ('*') */
} ads_user_signature_t;

typedef struct ads_pack_entry_t {
    const ads_pack_t* pack;
    uint32_t source_kind;          /* ADS_PACK_SOURCE_{BUILTIN,EXTERNAL} */
    uint32_t _reserved;            /* must be 0 */
} ads_pack_entry_t;

typedef struct ads_plan_options_t {
    size_t struct_size;
    const ads_slice_t* include_keys;
    size_t num_include_keys;
    const ads_slice_t* exclude_keys;
    size_t num_exclude_keys;
    const ads_slice_t* include_categories;
    size_t num_include_categories;
    const ads_slice_t* include_jurisdictions;
    size_t num_include_jurisdictions;
    const ads_user_signature_t* user_signatures;
    size_t num_user_signatures;
} ads_plan_options_t;

typedef struct ads_scan_options_t {
    size_t struct_size;
    uint32_t profile;              /* ADS_PROFILE_{BALANCED,HIGH_RECALL} */
    uint32_t flags;                /* reserved, must be 0 */
} ads_scan_options_t;

typedef struct ads_finding_view_t {
    uint16_t detector_id;
    uint16_t severity;
    uint32_t field_index;
    uint32_t flags;
    uint32_t validator_strength;
    size_t start;
    size_t end;
    uint16_t confidence_bp;
    uint16_t _reserved;
} ads_finding_view_t;

typedef struct ads_candidate_view_t {
    uint16_t detector_id;
    uint16_t severity;
    uint16_t confidence_bp;
    uint16_t _reserved0;
    uint32_t field_index;
    uint32_t flags;
    uint32_t validator_strength;
    uint32_t candidate_flags;
    size_t start;
    size_t end;
    double raw_logit;
} ads_candidate_view_t;

typedef struct ads_field_t {
    const uint8_t* name;
    size_t name_len;
    const uint8_t* value;
    size_t value_len;
} ads_field_t;

/* Core & diagnostics */
uint32_t ads_abi_version(void);
ads_status_t ads_last_error_message(
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len);

/* Pack loading & introspection */
ads_status_t ads_pack_builtin(ads_pack_t** out_pack);
ads_status_t ads_pack_load_bytes(
    const uint8_t* data,
    size_t len,
    const ads_pubkey_t* trusted_pubkeys,
    size_t num_trusted_keys,
    uint32_t trust_flags,
    ads_pack_t** out_pack);
ads_status_t ads_pack_load_file(
    const char* path_utf8,
    const ads_pubkey_t* trusted_pubkeys,
    size_t num_trusted_keys,
    uint32_t trust_flags,
    ads_pack_t** out_pack);
ads_status_t ads_pack_id(
    const ads_pack_t* pack,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len);
ads_status_t ads_pack_detector_count(
    const ads_pack_t* pack,
    size_t* out_count);
ads_status_t ads_pack_find_detector(
    const ads_pack_t* pack,
    const uint8_t* key_utf8,
    size_t key_len,
    uint16_t* out_detector_id);
ads_status_t ads_pack_detector_key(
    const ads_pack_t* pack,
    uint16_t detector_id,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len);
ads_status_t ads_pack_detector_meta(
    const ads_pack_t* pack,
    uint16_t detector_id,
    ads_detector_meta_t* out_meta);
void ads_pack_free(ads_pack_t* pack);

/* L0 pattern export, refinement, validation, masking */
ads_status_t ads_export_pattern(
    const ads_pack_t* pack,
    uint16_t detector_id,
    uint32_t dialect,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len,
    ads_exported_meta_t* out_meta);
ads_status_t ads_refine_span(
    const ads_pack_t* pack,
    uint16_t detector_id,
    const uint8_t* buf_ptr,
    size_t buf_len,
    size_t raw_start,
    size_t raw_end,
    uint32_t flags,
    size_t* out_val_start,
    size_t* out_val_end);
ads_status_t ads_verify(
    const ads_pack_t* pack,
    uint16_t detector_id,
    const uint8_t* val_ptr,
    size_t val_len,
    ads_verdict_result_t* out_verdict);
ads_status_t ads_verify_batch(
    const ads_pack_t* pack,
    uint16_t detector_id,
    const ads_slice_t* items,
    size_t count,
    ads_verdict_result_t* out_verdicts);
ads_status_t ads_mask(
    const ads_mask_config_t* cfg,
    const uint8_t* val_ptr,
    size_t val_len,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len);
ads_status_t ads_mask_detector(
    const ads_pack_t* pack,
    uint16_t detector_id,
    const uint8_t* val_ptr,
    size_t val_len,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len);

/* Plan, scratch, scanning, and findings (libangryscan) */
ads_status_t ads_plan_new(const ads_pack_t* pack, ads_plan_t** out_plan);
ads_status_t ads_plan_new_multi(
    const ads_pack_entry_t* entries,
    size_t num_entries,
    const ads_plan_options_t* options,
    ads_plan_t** out_plan);
void ads_plan_free(ads_plan_t* plan);
ads_status_t ads_plan_detector_count(
    const ads_plan_t* plan,
    size_t* out_count);
ads_status_t ads_plan_find_detector(
    const ads_plan_t* plan,
    const uint8_t* key_utf8,
    size_t key_len,
    uint16_t* out_detector_id);
ads_status_t ads_plan_detector_key(
    const ads_plan_t* plan,
    uint16_t detector_id,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len);

ads_status_t ads_scratch_new(
    const ads_plan_t* plan,
    size_t max_bytes,
    ads_scratch_t** out_scratch);
void ads_scratch_free(ads_scratch_t* scratch);

ads_status_t ads_scan_text(
    const ads_plan_t* plan,
    ads_scratch_t* scratch,
    const uint8_t* text,
    size_t text_len,
    ads_findings_t** out_findings);
ads_status_t ads_scan_text_ex(
    const ads_plan_t* plan,
    ads_scratch_t* scratch,
    const uint8_t* text,
    size_t text_len,
    const ads_scan_options_t* options,
    ads_findings_t** out_findings);
ads_status_t ads_scan_record(
    const ads_plan_t* plan,
    ads_scratch_t* scratch,
    const ads_field_t* fields,
    size_t num_fields,
    ads_findings_t** out_findings);
ads_status_t ads_scan_record_ex(
    const ads_plan_t* plan,
    ads_scratch_t* scratch,
    const ads_field_t* fields,
    size_t num_fields,
    const ads_scan_options_t* options,
    ads_findings_t** out_findings);

size_t ads_findings_len(const ads_findings_t* findings);
ads_status_t ads_findings_get(
    const ads_findings_t* findings,
    size_t idx,
    ads_finding_view_t* out_view);
void ads_findings_free(ads_findings_t* findings);

ads_status_t ads_scan_text_candidates(
    const ads_plan_t* plan,
    ads_scratch_t* scratch,
    const uint8_t* text,
    size_t text_len,
    const ads_scan_options_t* options,
    ads_candidates_t** out_candidates);
ads_status_t ads_scan_record_candidates(
    const ads_plan_t* plan,
    ads_scratch_t* scratch,
    const ads_field_t* fields,
    size_t num_fields,
    const ads_scan_options_t* options,
    ads_candidates_t** out_candidates);
size_t ads_candidates_len(const ads_candidates_t* candidates);
ads_status_t ads_candidates_get(
    const ads_candidates_t* candidates,
    size_t index,
    ads_candidate_view_t* out_view);
void ads_candidates_free(ads_candidates_t* candidates);

#ifdef ADS_FFI_TEST_HOOKS
ads_status_t ads_test_trigger_panic(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* ANGRYSCAN_H */
