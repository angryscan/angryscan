#define ADS_FFI_TEST_HOOKS 1

#ifdef ADS_SMOKE_REVERSE_ORDER
#include "ads_plugin.h"
#include "angryscan.h"
#else
#include "angryscan.h"
#include "ads_plugin.h"
#endif

/* Fixed status codes */
_Static_assert(ADS_OK == 0, "ADS_OK must be 0");
_Static_assert(ADS_ERR_INVALID_ARGUMENT == 1, "ADS_ERR_INVALID_ARGUMENT must be 1");
_Static_assert(ADS_ERR_BUFFER_TOO_SMALL == 2, "ADS_ERR_BUFFER_TOO_SMALL must be 2");
_Static_assert(ADS_ERR_INVALID_SIGNATURE == 3, "ADS_ERR_INVALID_SIGNATURE must be 3");
_Static_assert(ADS_ERR_UNKNOWN_SIGNING_KEY == 4, "ADS_ERR_UNKNOWN_SIGNING_KEY must be 4");
_Static_assert(ADS_ERR_PACK_FORMAT == 5, "ADS_ERR_PACK_FORMAT must be 5");
_Static_assert(ADS_ERR_PACK_TOO_LARGE == 6, "ADS_ERR_PACK_TOO_LARGE must be 6");
_Static_assert(ADS_ERR_NO_BUILTIN_PACK == 7, "ADS_ERR_NO_BUILTIN_PACK must be 7");
_Static_assert(ADS_ERR_DETECTOR_NOT_FOUND == 8, "ADS_ERR_DETECTOR_NOT_FOUND must be 8");
_Static_assert(ADS_ERR_BOUNDARY_MISMATCH == 9, "ADS_ERR_BOUNDARY_MISMATCH must be 9");
_Static_assert(ADS_ERR_UNSUPPORTED_DIALECT == 10, "ADS_ERR_UNSUPPORTED_DIALECT must be 10");
_Static_assert(ADS_ERR_IO == 11, "ADS_ERR_IO must be 11");
_Static_assert(ADS_ERR_RESOURCE_LIMIT == 12, "ADS_ERR_RESOURCE_LIMIT must be 12");
_Static_assert(ADS_ERR_ABI_VERSION == 13, "ADS_ERR_ABI_VERSION must be 13");
_Static_assert(ADS_ERR_INVALID_STRUCT_SIZE == 14, "ADS_ERR_INVALID_STRUCT_SIZE must be 14");
_Static_assert(ADS_ERR_UNSUPPORTED == 15, "ADS_ERR_UNSUPPORTED must be 15");
_Static_assert(ADS_ERR_PRECONDITION_FAILED == 16, "ADS_ERR_PRECONDITION_FAILED must be 16");
_Static_assert(ADS_ERR_PERMISSION_DENIED == 17, "ADS_ERR_PERMISSION_DENIED must be 17");
_Static_assert(ADS_ERR_CANCELLED == 18, "ADS_ERR_CANCELLED must be 18");
_Static_assert(ADS_ERR_NOT_FOUND == 19, "ADS_ERR_NOT_FOUND must be 19");
_Static_assert(ADS_ERR_AUTH_FAILED == 20, "ADS_ERR_AUTH_FAILED must be 20");
_Static_assert(ADS_ERR_LOCKED == 21, "ADS_ERR_LOCKED must be 21");
_Static_assert(ADS_ERR_ALREADY_EXISTS == 22, "ADS_ERR_ALREADY_EXISTS must be 22");
_Static_assert(ADS_ERR_CURSOR_INVALID == 23, "ADS_ERR_CURSOR_INVALID must be 23");
_Static_assert(ADS_ERR_INTERNAL_PANIC == 255, "ADS_ERR_INTERNAL_PANIC must be 255");

/* Verdict & strength enums */
_Static_assert(ADS_VERDICT_FAIL == 0, "ADS_VERDICT_FAIL must be 0");
_Static_assert(ADS_VERDICT_PASS == 1, "ADS_VERDICT_PASS must be 1");
_Static_assert(ADS_VERDICT_UNKNOWN == 2, "ADS_VERDICT_UNKNOWN must be 2");

_Static_assert(ADS_STRENGTH_NONE == 0, "ADS_STRENGTH_NONE must be 0");
_Static_assert(ADS_STRENGTH_STRUCTURAL == 1, "ADS_STRENGTH_STRUCTURAL must be 1");
_Static_assert(ADS_STRENGTH_CHECKSUM_CRYPTO == 2, "ADS_STRENGTH_CHECKSUM_CRYPTO must be 2");

/* Dialect enums */
_Static_assert(ADS_DIALECT_RUST_REGEX == 1, "ADS_DIALECT_RUST_REGEX must be 1");
_Static_assert(ADS_DIALECT_VECTORSCAN == 2, "ADS_DIALECT_VECTORSCAN must be 2");
_Static_assert(ADS_DIALECT_RE2 == 3, "ADS_DIALECT_RE2 must be 3");
_Static_assert(ADS_DIALECT_PCRE2 == 4, "ADS_DIALECT_PCRE2 must be 4");
_Static_assert(ADS_DIALECT_POSTGRESQL == 5, "ADS_DIALECT_POSTGRESQL must be 5");
_Static_assert(ADS_DIALECT_CLICKHOUSE == 6, "ADS_DIALECT_CLICKHOUSE must be 6");

/* Mask enums */
_Static_assert(ADS_MASK_REDACT == 1, "ADS_MASK_REDACT must be 1");
_Static_assert(ADS_MASK_KEEP_FIRST == 2, "ADS_MASK_KEEP_FIRST must be 2");
_Static_assert(ADS_MASK_KEEP_LAST == 3, "ADS_MASK_KEEP_LAST must be 3");
_Static_assert(ADS_MASK_PRESERVE_FORMAT == 4, "ADS_MASK_PRESERVE_FORMAT must be 4");
_Static_assert(ADS_MASK_REDACT_LABEL == 5, "ADS_MASK_REDACT_LABEL must be 5");

/* Boundary enums */
_Static_assert(ADS_BOUNDARY_NONE == 0, "ADS_BOUNDARY_NONE must be 0");
_Static_assert(ADS_BOUNDARY_DIGIT == 1, "ADS_BOUNDARY_DIGIT must be 1");
_Static_assert(ADS_BOUNDARY_ALNUM == 2, "ADS_BOUNDARY_ALNUM must be 2");
_Static_assert(ADS_BOUNDARY_WORD_ASCII == 3, "ADS_BOUNDARY_WORD_ASCII must be 3");
_Static_assert(ADS_BOUNDARY_WORD_UNICODE == 4, "ADS_BOUNDARY_WORD_UNICODE must be 4");
_Static_assert(ADS_BOUNDARY_CUSTOM == 5, "ADS_BOUNDARY_CUSTOM must be 5");

/* Severity, trust, flags & scratch limits */
_Static_assert(ADS_SEVERITY_LOW == 1, "ADS_SEVERITY_LOW must be 1");
_Static_assert(ADS_SEVERITY_MEDIUM == 2, "ADS_SEVERITY_MEDIUM must be 2");
_Static_assert(ADS_SEVERITY_HIGH == 3, "ADS_SEVERITY_HIGH must be 3");
_Static_assert(ADS_SEVERITY_CRITICAL == 4, "ADS_SEVERITY_CRITICAL must be 4");
_Static_assert(ADS_FLAG_UNVERIFIED_PLUGIN_ERROR == (1u << 0), "ADS_FLAG_UNVERIFIED_PLUGIN_ERROR mismatch");
_Static_assert(ADS_FIELD_INDEX_NONE == UINT32_MAX, "ADS_FIELD_INDEX_NONE mismatch");
_Static_assert(ADS_REFINE_TRIM_WRAPPER == (1u << 0), "ADS_REFINE_TRIM_WRAPPER mismatch");
_Static_assert(ADS_SCRATCH_MIN_BYTES == 4096u, "ADS_SCRATCH_MIN_BYTES must be 4096");
_Static_assert(ADS_TRUST_REPLACE_BUILTIN == 0, "ADS_TRUST_REPLACE_BUILTIN must be 0");
_Static_assert(ADS_TRUST_INCLUDE_BUILTIN == 1, "ADS_TRUST_INCLUDE_BUILTIN must be 1");

/* M1 additive profile, pack source, user signature, and metadata constants */
_Static_assert(ADS_PROFILE_BALANCED == 0, "ADS_PROFILE_BALANCED must be 0");
_Static_assert(ADS_PROFILE_HIGH_RECALL == 1, "ADS_PROFILE_HIGH_RECALL must be 1");
_Static_assert(ADS_PACK_SOURCE_BUILTIN == 0, "ADS_PACK_SOURCE_BUILTIN must be 0");
_Static_assert(ADS_PACK_SOURCE_EXTERNAL == 1, "ADS_PACK_SOURCE_EXTERNAL must be 1");
_Static_assert(ADS_USER_SIG_BOUNDARY_SUBSTRING == 0, "ADS_USER_SIG_BOUNDARY_SUBSTRING must be 0");
_Static_assert(ADS_USER_SIG_BOUNDARY_WORD_PREFIX == 1, "ADS_USER_SIG_BOUNDARY_WORD_PREFIX must be 1");
_Static_assert(ADS_USER_SIG_BOUNDARY_WHOLE_WORD == 2, "ADS_USER_SIG_BOUNDARY_WHOLE_WORD must be 2");
_Static_assert(ADS_USER_SIG_CASE_INSENSITIVE == (1u << 0), "ADS_USER_SIG_CASE_INSENSITIVE mismatch");
_Static_assert(ADS_META_REQUIRES_CONTEXT == (1u << 0), "ADS_META_REQUIRES_CONTEXT mismatch");
_Static_assert(ADS_CANDIDATE_FLAG_PASSED_THRESHOLD == (1u << 0), "ADS_CANDIDATE_FLAG_PASSED_THRESHOLD mismatch");
_Static_assert(ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION == (1u << 1), "ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION mismatch");

/* Plugin ABI v1 enums */
_Static_assert(ADS_ABI_V1 == 1, "ADS_ABI_V1 must be 1");
_Static_assert(ADS_ABI_MINOR_V1_1 == 1, "ADS_ABI_MINOR_V1_1 must be 1");
_Static_assert(ADS_ABI_MINOR_V1_2 == 2, "ADS_ABI_MINOR_V1_2 must be 2");
_Static_assert(ADS_ABI_MINOR_V1_3 == 3, "ADS_ABI_MINOR_V1_3 must be 3");
_Static_assert(ADS_ABI_MINOR_V1_4 == 4, "ADS_ABI_MINOR_V1_4 must be 4");
_Static_assert(ADS_ABI_MINOR_V1_5 == 5, "ADS_ABI_MINOR_V1_5 must be 5");
_Static_assert(ADS_PLUGIN_KIND_VALIDATOR == 1, "ADS_PLUGIN_KIND_VALIDATOR must be 1");
_Static_assert(ADS_PLUGIN_KIND_ANALYZER == 2, "ADS_PLUGIN_KIND_ANALYZER must be 2");
_Static_assert(ADS_PLUGIN_KIND_ENGINE == 3, "ADS_PLUGIN_KIND_ENGINE must be 3");
_Static_assert(ADS_PLUGIN_KIND_EXTRACTOR == 4, "ADS_PLUGIN_KIND_EXTRACTOR must be 4");
_Static_assert(ADS_PLUGIN_KIND_CONNECTOR == 5, "ADS_PLUGIN_KIND_CONNECTOR must be 5");
_Static_assert(ADS_PLUGIN_KIND_EXPORTER == 6, "ADS_PLUGIN_KIND_EXPORTER must be 6");
_Static_assert(ADS_SPAN_SIGNAL_BOOST_ONLY == (1u << 0), "ADS_SPAN_SIGNAL_BOOST_ONLY mismatch");
_Static_assert(ADS_ENGINE_MATCH_END_ONLY == 1u, "ADS_ENGINE_MATCH_END_ONLY must be 1");
_Static_assert(ADS_ENGINE_RULE_STATUS_REJECTED == 0u, "ADS_ENGINE_RULE_STATUS_REJECTED must be 0");
_Static_assert(ADS_ENGINE_RULE_STATUS_END_ONLY == 1u, "ADS_ENGINE_RULE_STATUS_END_ONLY must be 1");
_Static_assert(ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST == 2u, "ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST must be 2");

/* Plugin ABI v1.2 enums */
_Static_assert(ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES == 1048576u, "ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES must be 1 MiB");
_Static_assert(ADS_OFFSET_MAP_IDENTITY == 1, "ADS_OFFSET_MAP_IDENTITY must be 1");
_Static_assert(ADS_OFFSET_MAP_RUNS == 2, "ADS_OFFSET_MAP_RUNS must be 2");
_Static_assert(ADS_READ_PLAN_FULL == 0, "ADS_READ_PLAN_FULL must be 0");
_Static_assert(ADS_READ_PLAN_FAST_SCAN == 1, "ADS_READ_PLAN_FAST_SCAN must be 1");
_Static_assert(ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE == (1u << 0), "ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE must be 1 << 0");
_Static_assert(ADS_EXTRACT_OUTCOME_COMPLETED == 1, "ADS_EXTRACT_OUTCOME_COMPLETED must be 1");
_Static_assert(ADS_EXTRACT_OUTCOME_SKIPPED == 2, "ADS_EXTRACT_OUTCOME_SKIPPED must be 2");
_Static_assert(ADS_EXTRACT_OUTCOME_ESCALATE == 3, "ADS_EXTRACT_OUTCOME_ESCALATE must be 3");
_Static_assert(ADS_SKIP_REASON_NONE == 0, "ADS_SKIP_REASON_NONE must be 0");
_Static_assert(ADS_SKIP_REASON_ENCRYPTED == 1, "ADS_SKIP_REASON_ENCRYPTED must be 1");
_Static_assert(ADS_SKIP_REASON_BINARY_UNSUPPORTED == 2, "ADS_SKIP_REASON_BINARY_UNSUPPORTED must be 2");
_Static_assert(ADS_SKIP_REASON_PRE_SCAN_FILTERED == 3, "ADS_SKIP_REASON_PRE_SCAN_FILTERED must be 3");
_Static_assert(ADS_SKIP_REASON_UNCHANGED_INCREMENTAL == 4, "ADS_SKIP_REASON_UNCHANGED_INCREMENTAL must be 4");
_Static_assert(ADS_SKIP_REASON_ESCALATION_UNAVAILABLE == 5, "ADS_SKIP_REASON_ESCALATION_UNAVAILABLE must be 5");
_Static_assert(ADS_ESCALATE_REASON_NONE == 0, "ADS_ESCALATE_REASON_NONE must be 0");
_Static_assert(ADS_ESCALATE_REASON_ENCRYPTED == 1, "ADS_ESCALATE_REASON_ENCRYPTED must be 1");
_Static_assert(ADS_ESCALATE_REASON_FORMAT_SPECIFIC == 8, "ADS_ESCALATE_REASON_FORMAT_SPECIFIC must be 8");
_Static_assert(ADS_EXPORT_OBJECT_STATUS_AFFECTED == 1, "ADS_EXPORT_OBJECT_STATUS_AFFECTED must be 1");
_Static_assert(ADS_EXPORT_OBJECT_STATUS_CLEAN == 2, "ADS_EXPORT_OBJECT_STATUS_CLEAN must be 2");
_Static_assert(ADS_EXPORT_OBJECT_STATUS_SKIPPED == 3, "ADS_EXPORT_OBJECT_STATUS_SKIPPED must be 3");
_Static_assert(ADS_EXPORT_OBJECT_STATUS_ERRORED == 4, "ADS_EXPORT_OBJECT_STATUS_ERRORED must be 4");

/* Struct size invariants (v1.1 and additive v1.2) */
_Static_assert(sizeof(ads_slice_t) >= sizeof(const uint8_t*) + sizeof(size_t), "ads_slice_t ABI layout mismatch");
_Static_assert(sizeof(ads_pubkey_t) == 32, "ads_pubkey_t must be 32 bytes");
_Static_assert(ADS_PLUGIN_MIN_V1_STRUCT_SIZE == sizeof(ads_plugin_descriptor_v1_t), "ADS_PLUGIN_MIN_V1_STRUCT_SIZE mismatch");
_Static_assert(ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE == sizeof(ads_validator_ops_v1_t), "ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE mismatch");
_Static_assert(ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE == sizeof(ads_analyzer_ops_v1_t), "ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE mismatch");

/* v1.4 connector capabilities flags & ops/struct layout invariants */
_Static_assert(ADS_CONNECTOR_CAP_RECORD_STREAM == (1u << 0), "ADS_CONNECTOR_CAP_RECORD_STREAM mismatch");
_Static_assert(ADS_CONNECTOR_CAP_BYTE_READ == (1u << 1), "ADS_CONNECTOR_CAP_BYTE_READ mismatch");
_Static_assert(ADS_CONNECTOR_CAP_RANDOM_ACCESS == (1u << 2), "ADS_CONNECTOR_CAP_RANDOM_ACCESS mismatch");
_Static_assert(ADS_CONNECTOR_CAP_WRITE_BACK == (1u << 3), "ADS_CONNECTOR_CAP_WRITE_BACK mismatch");
_Static_assert(ADS_CONNECTOR_CAP_CURSOR_RESUME == (1u << 4), "ADS_CONNECTOR_CAP_CURSOR_RESUME mismatch");
_Static_assert(ADS_CONNECTOR_CAP_TEST_CONNECTION == (1u << 5), "ADS_CONNECTOR_CAP_TEST_CONNECTION mismatch");
_Static_assert(ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN == (1u << 6), "ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN mismatch");
_Static_assert(ADS_CONNECTOR_CAP_LIST_CHILDREN == (1u << 7), "ADS_CONNECTOR_CAP_LIST_CHILDREN mismatch");
_Static_assert(ADS_CONNECTOR_CAP_MULTI_ROOT == (1u << 8), "ADS_CONNECTOR_CAP_MULTI_ROOT mismatch");

_Static_assert(ADS_CONNECTOR_CHILD_KIND_DIR == 1, "ADS_CONNECTOR_CHILD_KIND_DIR must be 1");
_Static_assert(ADS_CONNECTOR_CHILD_KIND_PREFIX == 2, "ADS_CONNECTOR_CHILD_KIND_PREFIX must be 2");
_Static_assert(ADS_CONNECTOR_CHILD_KIND_BUCKET == 3, "ADS_CONNECTOR_CHILD_KIND_BUCKET must be 3");
_Static_assert(ADS_CONNECTOR_CHILD_KIND_SCHEMA == 4, "ADS_CONNECTOR_CHILD_KIND_SCHEMA must be 4");
_Static_assert(ADS_CONNECTOR_CHILD_KIND_TABLE == 5, "ADS_CONNECTOR_CHILD_KIND_TABLE must be 5");
_Static_assert(ADS_CONNECTOR_CHILD_KIND_COLLECTION == 6, "ADS_CONNECTOR_CHILD_KIND_COLLECTION must be 6");
_Static_assert(ADS_CONNECTOR_CHILD_KIND_FILE == 7, "ADS_CONNECTOR_CHILD_KIND_FILE must be 7");
_Static_assert(ADS_CONNECTOR_CHILD_KIND_DATABASE == 8, "ADS_CONNECTOR_CHILD_KIND_DATABASE must be 8");
_Static_assert(ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN == 0, "ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN must be 0");
_Static_assert(ADS_CONNECTOR_HAS_CHILDREN_FALSE == 1, "ADS_CONNECTOR_HAS_CHILDREN_FALSE must be 1");
_Static_assert(ADS_CONNECTOR_HAS_CHILDREN_TRUE == 2, "ADS_CONNECTOR_HAS_CHILDREN_TRUE must be 2");

_Static_assert(ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE <= sizeof(ads_connector_ops_v1_t), "ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE must fit inside ads_connector_ops_v1_t");
_Static_assert(ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE < ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE, "ads_connector_ops_v1_t v1.4 must extend v1.1");
_Static_assert(ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE < ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE, "ads_connector_ops_v1_t v1.5 must extend v1.4");
_Static_assert(ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE == sizeof(ads_connector_ops_v1_t), "ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE mismatch");

_Static_assert(ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE == sizeof(ads_connector_capabilities_v1_4_t), "ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE mismatch");
_Static_assert(ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE < ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE, "ads_connector_discover_ctx_v1_4_t v1.5 must extend v1.4");
_Static_assert(ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE == sizeof(ads_connector_discover_ctx_v1_4_t), "ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE mismatch");
_Static_assert(ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE == sizeof(ads_connector_open_opts_v1_4_t), "ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE mismatch");
_Static_assert(ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE == sizeof(ads_connector_object_meta_v1_4_t), "ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE mismatch");
_Static_assert(ADS_RECORD_ROW_V1_4_STRUCT_SIZE == sizeof(ads_record_row_v1_4_t), "ADS_RECORD_ROW_V1_4_STRUCT_SIZE mismatch");
_Static_assert(ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE == sizeof(ads_connector_write_req_v1_4_t), "ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE mismatch");
_Static_assert(ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE == sizeof(ads_connector_write_result_v1_4_t), "ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE mismatch");
_Static_assert(ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE == sizeof(ads_connector_child_entry_v1_5_t), "ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE mismatch");
_Static_assert(ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE == sizeof(ads_connector_list_req_v1_5_t), "ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE mismatch");
_Static_assert(ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE == sizeof(ads_connector_list_callbacks_v1_5_t), "ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE mismatch");

_Static_assert(offsetof(ads_connector_capabilities_v1_4_t, struct_size) == 0, "ads_connector_capabilities_v1_4_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_capabilities_v1_4_t, uri_schemes_utf8) == 16, "ads_connector_capabilities_v1_4_t must have 0 implicit padding");
_Static_assert(offsetof(ads_connector_capabilities_v1_4_t, uri_schemes_len) + sizeof(size_t) == sizeof(ads_connector_capabilities_v1_4_t), "ads_connector_capabilities_v1_4_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_connector_capabilities_v1_4_t) == 32, "ads_connector_capabilities_v1_4_t must be 32 bytes on 64-bit");

_Static_assert(offsetof(ads_connector_discover_ctx_v1_4_t, struct_size) == 0, "ads_connector_discover_ctx_v1_4_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_discover_ctx_v1_4_t, max_file_size_bytes) == 8, "ads_connector_discover_ctx_v1_4_t must have 0 implicit padding");
_Static_assert(sizeof(size_t) != 8 || ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE == 48, "ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE must be 48 bytes on 64-bit");
_Static_assert(offsetof(ads_connector_discover_ctx_v1_4_t, selected_roots_json_utf8) == ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE, "ads_connector_discover_ctx_v1_4_t v1.5 tail must start at v1.4 boundary");
_Static_assert(offsetof(ads_connector_discover_ctx_v1_4_t, selected_roots_json_len) + sizeof(size_t) == sizeof(ads_connector_discover_ctx_v1_4_t), "ads_connector_discover_ctx_v1_4_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE == 64, "ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE must be 64 bytes on 64-bit");

/* v1.5 connector list_children layout invariants (zero implicit padding on 64-bit) */
_Static_assert(offsetof(ads_connector_child_entry_v1_5_t, struct_size) == 0, "ads_connector_child_entry_v1_5_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_child_entry_v1_5_t, entry_kind) == 4, "ads_connector_child_entry_v1_5_t.entry_kind offset mismatch");
_Static_assert(offsetof(ads_connector_child_entry_v1_5_t, has_children_hint) == 8, "ads_connector_child_entry_v1_5_t.has_children_hint offset mismatch");
_Static_assert(offsetof(ads_connector_child_entry_v1_5_t, _reserved1) == 12, "ads_connector_child_entry_v1_5_t._reserved1 offset mismatch");
_Static_assert(offsetof(ads_connector_child_entry_v1_5_t, item_count_hint) == 16, "ads_connector_child_entry_v1_5_t must have 0 implicit padding before item_count_hint");
_Static_assert(offsetof(ads_connector_child_entry_v1_5_t, size_bytes) == 24, "ads_connector_child_entry_v1_5_t.size_bytes offset mismatch");
_Static_assert(offsetof(ads_connector_child_entry_v1_5_t, opaque_key_utf8) == 32, "ads_connector_child_entry_v1_5_t.opaque_key_utf8 offset mismatch");
_Static_assert(offsetof(ads_connector_child_entry_v1_5_t, display_name_len) + sizeof(size_t) == sizeof(ads_connector_child_entry_v1_5_t), "ads_connector_child_entry_v1_5_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_connector_child_entry_v1_5_t) == 64, "ads_connector_child_entry_v1_5_t must be 64 bytes on 64-bit");

_Static_assert(offsetof(ads_connector_list_req_v1_5_t, struct_size) == 0, "ads_connector_list_req_v1_5_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_list_req_v1_5_t, page_size) == 4, "ads_connector_list_req_v1_5_t.page_size offset mismatch");
_Static_assert(offsetof(ads_connector_list_req_v1_5_t, parent_key_utf8) == 8, "ads_connector_list_req_v1_5_t must have 0 implicit padding before parent_key_utf8");
_Static_assert(offsetof(ads_connector_list_req_v1_5_t, check_cancelled) + sizeof(((ads_connector_list_req_v1_5_t*)0)->check_cancelled) == sizeof(ads_connector_list_req_v1_5_t), "ads_connector_list_req_v1_5_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_connector_list_req_v1_5_t) == 72, "ads_connector_list_req_v1_5_t must be 72 bytes on 64-bit");

_Static_assert(offsetof(ads_connector_list_callbacks_v1_5_t, struct_size) == 0, "ads_connector_list_callbacks_v1_5_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_list_callbacks_v1_5_t, _reserved) == 4, "ads_connector_list_callbacks_v1_5_t._reserved offset mismatch");
_Static_assert(offsetof(ads_connector_list_callbacks_v1_5_t, ctx) == 8, "ads_connector_list_callbacks_v1_5_t must have 0 implicit padding before ctx");
_Static_assert(offsetof(ads_connector_list_callbacks_v1_5_t, on_page_end) + sizeof(((ads_connector_list_callbacks_v1_5_t*)0)->on_page_end) == sizeof(ads_connector_list_callbacks_v1_5_t), "ads_connector_list_callbacks_v1_5_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_connector_list_callbacks_v1_5_t) == 32, "ads_connector_list_callbacks_v1_5_t must be 32 bytes on 64-bit");

_Static_assert(offsetof(ads_connector_open_opts_v1_4_t, struct_size) == 0, "ads_connector_open_opts_v1_4_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_open_opts_v1_4_t, fast_scan_max_rows) == 16, "ads_connector_open_opts_v1_4_t must have 0 implicit padding");
_Static_assert(offsetof(ads_connector_open_opts_v1_4_t, check_cancelled) + sizeof(((ads_connector_open_opts_v1_4_t*)0)->check_cancelled) == sizeof(ads_connector_open_opts_v1_4_t), "ads_connector_open_opts_v1_4_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_connector_open_opts_v1_4_t) == 64, "ads_connector_open_opts_v1_4_t must be 64 bytes on 64-bit");

_Static_assert(offsetof(ads_connector_object_meta_v1_4_t, struct_size) == 0, "ads_connector_object_meta_v1_4_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_object_meta_v1_4_t, total_len) == 8, "ads_connector_object_meta_v1_4_t must have 0 implicit padding");
_Static_assert(offsetof(ads_connector_object_meta_v1_4_t, content_type_len) + sizeof(size_t) == sizeof(ads_connector_object_meta_v1_4_t), "ads_connector_object_meta_v1_4_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_connector_object_meta_v1_4_t) == 56, "ads_connector_object_meta_v1_4_t must be 56 bytes on 64-bit");

_Static_assert(offsetof(ads_record_row_v1_4_t, struct_size) == 0, "ads_record_row_v1_4_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_record_row_v1_4_t, fields) == 8, "ads_record_row_v1_4_t must have 0 implicit padding");
_Static_assert(offsetof(ads_record_row_v1_4_t, field_count) + sizeof(size_t) == sizeof(ads_record_row_v1_4_t), "ads_record_row_v1_4_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_record_row_v1_4_t) == 24, "ads_record_row_v1_4_t must be 24 bytes on 64-bit");

_Static_assert(offsetof(ads_connector_write_req_v1_4_t, struct_size) == 0, "ads_connector_write_req_v1_4_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_write_req_v1_4_t, total_bytes) == 16, "ads_connector_write_req_v1_4_t must have 0 implicit padding before total_bytes");
_Static_assert(offsetof(ads_connector_write_req_v1_4_t, content_sha256) == 40, "ads_connector_write_req_v1_4_t.content_sha256 offset mismatch");
_Static_assert(offsetof(ads_connector_write_req_v1_4_t, opaque_key_utf8) == 72, "ads_connector_write_req_v1_4_t.opaque_key_utf8 offset mismatch");
_Static_assert(offsetof(ads_connector_write_req_v1_4_t, check_cancelled) + sizeof(((ads_connector_write_req_v1_4_t*)0)->check_cancelled) == sizeof(ads_connector_write_req_v1_4_t), "ads_connector_write_req_v1_4_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_connector_write_req_v1_4_t) == 160, "ads_connector_write_req_v1_4_t must be 160 bytes on 64-bit");

_Static_assert(offsetof(ads_connector_write_result_v1_4_t, struct_size) == 0, "ads_connector_write_result_v1_4_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_write_result_v1_4_t, new_size_bytes) == 8, "ads_connector_write_result_v1_4_t must have 0 implicit padding before new_size_bytes");
_Static_assert(offsetof(ads_connector_write_result_v1_4_t, new_etag_buf) == 24, "ads_connector_write_result_v1_4_t.new_etag_buf offset mismatch");
_Static_assert(offsetof(ads_connector_write_result_v1_4_t, backup_uri_buf) == 24 + sizeof(ads_mutable_slice_v1_t), "ads_connector_write_result_v1_4_t.backup_uri_buf offset mismatch");
_Static_assert(offsetof(ads_connector_write_result_v1_4_t, new_content_sha256) == 24 + 2 * sizeof(ads_mutable_slice_v1_t), "ads_connector_write_result_v1_4_t.new_content_sha256 offset mismatch");
_Static_assert(offsetof(ads_connector_write_result_v1_4_t, new_content_sha256) + 32 == sizeof(ads_connector_write_result_v1_4_t), "ads_connector_write_result_v1_4_t tail padding mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_connector_write_result_v1_4_t) == 104, "ads_connector_write_result_v1_4_t must be 104 bytes on 64-bit");

/* v1.1 minimum sizes for structs extended in v1.3 */
_Static_assert(ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE <= sizeof(ads_engine_ops_v1_t), "ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE must fit inside ads_engine_ops_v1_t");
_Static_assert(ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE < ADS_ENGINE_OPS_V1_3_STRUCT_SIZE, "ads_engine_ops_v1_t v1.3 must extend v1.1");
_Static_assert(ADS_ENGINE_OPS_V1_3_STRUCT_SIZE == sizeof(ads_engine_ops_v1_t), "ADS_ENGINE_OPS_V1_3_STRUCT_SIZE mismatch");

/* v1.3 engine match & program info layout invariants */
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_engine_match_v1_t) == 24, "ads_engine_match_v1_t must be 24 bytes on 64-bit");
_Static_assert(offsetof(ads_engine_match_v1_t, rule_index) == 0, "ads_engine_match_v1_t.rule_index offset mismatch");
_Static_assert(offsetof(ads_engine_match_v1_t, match_flags) == 4, "ads_engine_match_v1_t.match_flags must be at offset 4");
_Static_assert(offsetof(ads_engine_match_v1_t, reserved) == 5, "ads_engine_match_v1_t.reserved must be at offset 5");
_Static_assert(offsetof(ads_engine_program_info_v1_t, struct_size) == 0, "ads_engine_program_info_v1_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_engine_program_info_v1_t, database_bytes) == 24, "ads_engine_program_info_v1_t.database_bytes must be at offset 24");
_Static_assert(sizeof(ads_engine_program_info_v1_t) == 40, "ads_engine_program_info_v1_t must be 40 bytes");

/* v1.1 minimum sizes for structs extended in v1.2 */
_Static_assert(ADS_HOST_API_MIN_V1_1_STRUCT_SIZE <= sizeof(ads_host_api_v1_t), "ADS_HOST_API_MIN_V1_1_STRUCT_SIZE must fit inside ads_host_api_v1_t");
_Static_assert(ADS_HOST_API_MIN_V1_1_STRUCT_SIZE < ADS_HOST_API_V1_2_STRUCT_SIZE, "ads_host_api_v1_t v1.2 must extend v1.1");
_Static_assert(ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE <= sizeof(ads_extractor_sink_v1_t), "ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE must fit inside ads_extractor_sink_v1_t");
_Static_assert(ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE < ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE, "ads_extractor_sink_v1_t v1.2 must extend v1.1");
_Static_assert(ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE <= sizeof(ads_extractor_ops_v1_t), "ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE must fit inside ads_extractor_ops_v1_t");
_Static_assert(ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE < ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE, "ads_extractor_ops_v1_t v1.2 must extend v1.1");
_Static_assert(ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE <= sizeof(ads_export_sink_v1_t), "ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE must fit inside ads_export_sink_v1_t");
_Static_assert(ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE < ADS_EXPORT_SINK_V1_2_STRUCT_SIZE, "ads_export_sink_v1_t v1.2 must extend v1.1");
_Static_assert(ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE <= sizeof(ads_exporter_ops_v1_t), "ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE must fit inside ads_exporter_ops_v1_t");
_Static_assert(ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE < ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE, "ads_exporter_ops_v1_t v1.2 must extend v1.1");

/* v1.2 full struct sizes and struct_size offset invariants */
_Static_assert(ADS_HOST_API_V1_2_STRUCT_SIZE == sizeof(ads_host_api_v1_t), "ADS_HOST_API_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE == sizeof(ads_extractor_sink_v1_t), "ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE == sizeof(ads_extractor_ops_v1_t), "ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXPORT_SINK_V1_2_STRUCT_SIZE == sizeof(ads_export_sink_v1_t), "ADS_EXPORT_SINK_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE == sizeof(ads_exporter_ops_v1_t), "ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_OFFSET_MAP_V1_2_STRUCT_SIZE == sizeof(ads_offset_map_v1_2_t), "ADS_OFFSET_MAP_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE == sizeof(ads_locator_segment_v1_2_t), "ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_RECORD_FIELD_V1_2_STRUCT_SIZE == sizeof(ads_record_field_v1_2_t), "ADS_RECORD_FIELD_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE == sizeof(ads_extractor_capabilities_v1_2_t), "ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE == sizeof(ads_extract_context_v1_2_t), "ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE == sizeof(ads_extract_outcome_v1_2_t), "ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE == sizeof(ads_export_object_v1_2_t), "ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE == sizeof(ads_export_finding_v1_2_t), "ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE mismatch");
_Static_assert(ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE == sizeof(ads_export_distinct_v1_2_t), "ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE mismatch");

_Static_assert(offsetof(ads_analyzer_ops_v1_t, struct_size) == 0, "ads_analyzer_ops_v1_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_engine_ops_v1_t, struct_size) == 0, "ads_engine_ops_v1_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_extractor_ops_v1_t, struct_size) == 0, "ads_extractor_ops_v1_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_connector_ops_v1_t, struct_size) == 0, "ads_connector_ops_v1_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_exporter_ops_v1_t, struct_size) == 0, "ads_exporter_ops_v1_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_offset_map_v1_2_t, struct_size) == 0, "ads_offset_map_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_locator_segment_v1_2_t, struct_size) == 0, "ads_locator_segment_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_record_field_v1_2_t, struct_size) == 0, "ads_record_field_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_extractor_capabilities_v1_2_t, struct_size) == 0, "ads_extractor_capabilities_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_extract_context_v1_2_t, struct_size) == 0, "ads_extract_context_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_extract_context_v1_2_t, flags) == 76, "ads_extract_context_v1_2_t.flags must be at offset 76");
_Static_assert(offsetof(ads_extract_outcome_v1_2_t, struct_size) == 0, "ads_extract_outcome_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_export_object_v1_2_t, struct_size) == 0, "ads_export_object_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_export_finding_v1_2_t, struct_size) == 0, "ads_export_finding_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_export_distinct_v1_2_t, struct_size) == 0, "ads_export_distinct_v1_2_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_detector_meta_t, struct_size) == 0, "ads_detector_meta_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_detector_meta_t, jurisdiction_utf8) + sizeof(ads_slice_t) == sizeof(ads_detector_meta_t), "ads_detector_meta_t layout mismatch");
_Static_assert(offsetof(ads_user_signature_t, struct_size) == 0, "ads_user_signature_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_user_signature_t, mask_cfg) + sizeof(ads_mask_config_t) == sizeof(ads_user_signature_t), "ads_user_signature_t layout mismatch");
_Static_assert(offsetof(ads_pack_entry_t, pack) == 0, "ads_pack_entry_t.pack must be at offset 0");
_Static_assert(offsetof(ads_pack_entry_t, _reserved) + sizeof(uint32_t) == sizeof(ads_pack_entry_t), "ads_pack_entry_t layout mismatch");
_Static_assert(offsetof(ads_plan_options_t, struct_size) == 0, "ads_plan_options_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_plan_options_t, num_user_signatures) + sizeof(size_t) == sizeof(ads_plan_options_t), "ads_plan_options_t layout mismatch");
_Static_assert(offsetof(ads_scan_options_t, struct_size) == 0, "ads_scan_options_t.struct_size must be at offset 0");
_Static_assert(offsetof(ads_scan_options_t, flags) + sizeof(uint32_t) == sizeof(ads_scan_options_t), "ads_scan_options_t layout mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_finding_view_t) == 40, "ads_finding_view_t must be 40 bytes on 64-bit");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_candidate_view_t) == 48, "ads_candidate_view_t must be 48 bytes on 64-bit");
_Static_assert(offsetof(ads_candidate_view_t, raw_logit) + sizeof(double) == sizeof(ads_candidate_view_t), "ads_candidate_view_t layout mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(ads_span_finding_v1_t) == 48, "ads_span_finding_v1_t must be 48 bytes on 64-bit");
_Static_assert(offsetof(ads_span_finding_v1_t, signal_flags) == offsetof(ads_span_finding_v1_t, has_external_llr) + 1, "ads_span_finding_v1_t.signal_flags offset mismatch");
_Static_assert(offsetof(ads_span_finding_v1_t, reserved) == offsetof(ads_span_finding_v1_t, signal_flags) + 1, "ads_span_finding_v1_t.reserved offset mismatch");
_Static_assert(offsetof(ads_span_finding_v1_t, external_llr) + sizeof(double) == sizeof(ads_span_finding_v1_t), "ads_span_finding_v1_t layout mismatch");

void ads_smoke_check_signatures(void) {
    uint32_t (*fn_abi_version)(void) = &ads_abi_version;
    ads_status_t (*fn_last_error)(uint8_t*, size_t, size_t*) = &ads_last_error_message;
    ads_status_t (*fn_pack_builtin)(ads_pack_t**) = &ads_pack_builtin;
    ads_status_t (*fn_pack_load_bytes)(const uint8_t*, size_t, const ads_pubkey_t*, size_t, uint32_t, ads_pack_t**) = &ads_pack_load_bytes;
    ads_status_t (*fn_pack_load_file)(const char*, const ads_pubkey_t*, size_t, uint32_t, ads_pack_t**) = &ads_pack_load_file;
    ads_status_t (*fn_pack_count)(const ads_pack_t*, size_t*) = &ads_pack_detector_count;
    ads_status_t (*fn_pack_id)(const ads_pack_t*, uint8_t*, size_t, size_t*) = &ads_pack_id;
    ads_status_t (*fn_pack_find)(const ads_pack_t*, const uint8_t*, size_t, uint16_t*) = &ads_pack_find_detector;
    ads_status_t (*fn_pack_key)(const ads_pack_t*, uint16_t, uint8_t*, size_t, size_t*) = &ads_pack_detector_key;
    ads_status_t (*fn_pack_meta)(const ads_pack_t*, uint16_t, ads_detector_meta_t*) = &ads_pack_detector_meta;
    void (*fn_pack_free)(ads_pack_t*) = &ads_pack_free;

    ads_status_t (*fn_export_pattern)(const ads_pack_t*, uint16_t, uint32_t, uint8_t*, size_t, size_t*, ads_exported_meta_t*) = &ads_export_pattern;
    ads_status_t (*fn_refine_span)(const ads_pack_t*, uint16_t, const uint8_t*, size_t, size_t, size_t, uint32_t, size_t*, size_t*) = &ads_refine_span;
    ads_status_t (*fn_verify)(const ads_pack_t*, uint16_t, const uint8_t*, size_t, ads_verdict_result_t*) = &ads_verify;
    ads_status_t (*fn_verify_batch)(const ads_pack_t*, uint16_t, const ads_slice_t*, size_t, ads_verdict_result_t*) = &ads_verify_batch;
    ads_status_t (*fn_mask)(const ads_mask_config_t*, const uint8_t*, size_t, uint8_t*, size_t, size_t*) = &ads_mask;
    ads_status_t (*fn_mask_detector)(const ads_pack_t*, uint16_t, const uint8_t*, size_t, uint8_t*, size_t, size_t*) = &ads_mask_detector;

    ads_status_t (*fn_plan_new)(const ads_pack_t*, ads_plan_t**) = &ads_plan_new;
    ads_status_t (*fn_plan_new_multi)(const ads_pack_entry_t*, size_t, const ads_plan_options_t*, ads_plan_t**) = &ads_plan_new_multi;
    void (*fn_plan_free)(ads_plan_t*) = &ads_plan_free;
    ads_status_t (*fn_plan_count)(const ads_plan_t*, size_t*) = &ads_plan_detector_count;
    ads_status_t (*fn_plan_find)(const ads_plan_t*, const uint8_t*, size_t, uint16_t*) = &ads_plan_find_detector;
    ads_status_t (*fn_plan_key)(const ads_plan_t*, uint16_t, uint8_t*, size_t, size_t*) = &ads_plan_detector_key;

    ads_status_t (*fn_scratch_new)(const ads_plan_t*, size_t, ads_scratch_t**) = &ads_scratch_new;
    void (*fn_scratch_free)(ads_scratch_t*) = &ads_scratch_free;
    ads_status_t (*fn_scan_text)(const ads_plan_t*, ads_scratch_t*, const uint8_t*, size_t, ads_findings_t**) = &ads_scan_text;
    ads_status_t (*fn_scan_text_ex)(const ads_plan_t*, ads_scratch_t*, const uint8_t*, size_t, const ads_scan_options_t*, ads_findings_t**) = &ads_scan_text_ex;
    ads_status_t (*fn_scan_record)(const ads_plan_t*, ads_scratch_t*, const ads_field_t*, size_t, ads_findings_t**) = &ads_scan_record;
    ads_status_t (*fn_scan_record_ex)(const ads_plan_t*, ads_scratch_t*, const ads_field_t*, size_t, const ads_scan_options_t*, ads_findings_t**) = &ads_scan_record_ex;

    size_t (*fn_findings_len)(const ads_findings_t*) = &ads_findings_len;
    ads_status_t (*fn_findings_get)(const ads_findings_t*, size_t, ads_finding_view_t*) = &ads_findings_get;
    void (*fn_findings_free)(ads_findings_t*) = &ads_findings_free;

    ads_status_t (*fn_scan_text_candidates)(const ads_plan_t*, ads_scratch_t*, const uint8_t*, size_t, const ads_scan_options_t*, ads_candidates_t**) = &ads_scan_text_candidates;
    ads_status_t (*fn_scan_record_candidates)(const ads_plan_t*, ads_scratch_t*, const ads_field_t*, size_t, const ads_scan_options_t*, ads_candidates_t**) = &ads_scan_record_candidates;
    size_t (*fn_candidates_len)(const ads_candidates_t*) = &ads_candidates_len;
    ads_status_t (*fn_candidates_get)(const ads_candidates_t*, size_t, ads_candidate_view_t*) = &ads_candidates_get;
    void (*fn_candidates_free)(ads_candidates_t*) = &ads_candidates_free;

    ads_status_t (*fn_test_panic)(void) = &ads_test_trigger_panic;
    ads_plugin_entry_v1_fn fn_plugin_entry = &ads_plugin_entry_v1;

    (void)fn_abi_version;
    (void)fn_last_error;
    (void)fn_pack_builtin;
    (void)fn_pack_load_bytes;
    (void)fn_pack_load_file;
    (void)fn_pack_count;
    (void)fn_pack_id;
    (void)fn_pack_find;
    (void)fn_pack_key;
    (void)fn_pack_meta;
    (void)fn_pack_free;
    (void)fn_export_pattern;
    (void)fn_refine_span;
    (void)fn_verify;
    (void)fn_verify_batch;
    (void)fn_mask;
    (void)fn_mask_detector;
    (void)fn_plan_new;
    (void)fn_plan_new_multi;
    (void)fn_plan_free;
    (void)fn_plan_count;
    (void)fn_plan_find;
    (void)fn_plan_key;
    (void)fn_scratch_new;
    (void)fn_scratch_free;
    (void)fn_scan_text;
    (void)fn_scan_text_ex;
    (void)fn_scan_record;
    (void)fn_scan_record_ex;
    (void)fn_findings_len;
    (void)fn_findings_get;
    (void)fn_findings_free;
    (void)fn_scan_text_candidates;
    (void)fn_scan_record_candidates;
    (void)fn_candidates_len;
    (void)fn_candidates_get;
    (void)fn_candidates_free;
    (void)fn_test_panic;
    (void)fn_plugin_entry;
}
