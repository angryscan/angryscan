#ifndef ADS_PLUGIN_H
#define ADS_PLUGIN_H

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

enum {
    ADS_ABI_V1 = 1,
    ADS_ABI_MINOR_V1_1 = 1,
    ADS_ABI_MINOR_V1_2 = 2,
    ADS_ABI_MINOR_V1_3 = 3,
    ADS_ABI_MINOR_V1_4 = 4,
    ADS_ABI_MINOR_V1_5 = 5
};

enum {
    ADS_PLUGIN_KIND_VALIDATOR = 1,
    ADS_PLUGIN_KIND_ANALYZER = 2,
    ADS_PLUGIN_KIND_ENGINE = 3,
    ADS_PLUGIN_KIND_EXTRACTOR = 4,
    ADS_PLUGIN_KIND_CONNECTOR = 5,
    ADS_PLUGIN_KIND_EXPORTER = 6
};

typedef struct ads_host_api_v1_t {
    uint32_t abi_version;
    uint32_t struct_size;
    void* host_ctx;
    void* (*alloc)(void* host_ctx, size_t size, size_t align);
    void (*free)(void* host_ctx, void* ptr, size_t size, size_t align);
    void (*log)(void* host_ctx, uint32_t level, const uint8_t* msg, size_t len);
    /* v1.2 tail */
    const char* module_dir_utf8;
    size_t module_dir_len;
} ads_host_api_v1_t;

#define ADS_HOST_API_MIN_V1_1_STRUCT_SIZE \
    (offsetof(ads_host_api_v1_t, log) + sizeof(((ads_host_api_v1_t*)0)->log))
#define ADS_HOST_API_V1_2_STRUCT_SIZE sizeof(ads_host_api_v1_t)

typedef struct ads_validator_ops_v1_t {
    uint32_t struct_size;
    ads_status_t (*validate_batch)(
        void* state,
        const char* detector_key_utf8,
        size_t detector_key_len,
        const ads_slice_t* items,
        size_t count,
        uint8_t* out_verdicts);
} ads_validator_ops_v1_t;

#define ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE sizeof(ads_validator_ops_v1_t)

typedef struct ads_chunk_input_v1_t {
    uint64_t chunk_id;
    ads_slice_t data;
    const char* field_name_utf8;
    size_t field_name_len;
} ads_chunk_input_v1_t;

#define ADS_SPAN_SIGNAL_BOOST_ONLY ((uint8_t)(1u << 0))

typedef struct ads_span_finding_v1_t {
    uint64_t chunk_id;
    const char* detector_key_utf8;
    size_t detector_key_len;
    uint32_t start;
    uint32_t end;
    uint16_t confidence_bp;
    uint8_t has_external_llr;
    uint8_t signal_flags;
    uint8_t reserved[4];
    double external_llr;
} ads_span_finding_v1_t;

typedef struct ads_analyzer_ops_v1_t {
    uint32_t struct_size;
    ads_status_t (*analyze_batch)(
        void* state,
        const ads_chunk_input_v1_t* chunks,
        size_t chunk_count,
        ads_span_finding_v1_t** out_findings,
        size_t* out_count);
    void (*free_findings)(
        void* state,
        ads_span_finding_v1_t* findings,
        size_t count);
} ads_analyzer_ops_v1_t;

#define ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE sizeof(ads_analyzer_ops_v1_t)

#define ADS_ENGINE_MATCH_END_ONLY (1u << 0)

typedef struct ads_engine_match_v1_t {
    uint32_t rule_index;
    uint8_t match_flags;    /* ADS_ENGINE_MATCH_END_ONLY; unknown bits ignored */
    uint8_t reserved[3];    /* MUST be zeroed */
    size_t start;           /* byte offset when SOM known; ignored when END_ONLY set */
    size_t end;
} ads_engine_match_v1_t;

#define ADS_ENGINE_RULE_STATUS_REJECTED     0u
#define ADS_ENGINE_RULE_STATUS_END_ONLY     1u
#define ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST 2u

typedef struct ads_engine_program_info_v1_t {
    uint32_t struct_size;   /* set by host on input; plugin writes up to min(host, plugin) */
    uint32_t compiled_rule_count;
    uint32_t som_rule_count;
    uint32_t end_only_rule_count;
    uint32_t rejected_rule_count;
    uint32_t reserved;
    uint64_t database_bytes;
    uint64_t scratch_bytes;
} ads_engine_program_info_v1_t;

typedef struct ads_engine_ops_v1_t {
    uint32_t struct_size;
    ads_status_t (*compile_rules)(
        void* state,
        const ads_host_api_v1_t* host,
        const uint8_t* rules_json,
        size_t rules_len,
        void** out_prog);
    void (*destroy_program)(void* state, void* prog);
    ads_status_t (*new_scratch)(
        void* state,
        const void* prog,
        void** out_scratch);
    void (*destroy_scratch)(void* state, void* scratch);
    ads_status_t (*scan_window)(
        void* state,
        const void* prog,
        void* scratch,
        const uint8_t* data,
        size_t data_len,
        ads_engine_match_v1_t* out_matches,
        size_t matches_cap,
        size_t* out_match_count);
    /* v1.3 tail */
    ads_status_t (*probe_platform)(void* state);
    ads_status_t (*get_program_info)(
        void* state,
        const void* prog,
        ads_engine_program_info_v1_t* out_info,
        uint8_t* out_rule_statuses,
        size_t rule_statuses_cap,
        size_t* out_rule_status_count);
} ads_engine_ops_v1_t;

#define ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE \
    (offsetof(ads_engine_ops_v1_t, scan_window) + sizeof(((ads_engine_ops_v1_t*)0)->scan_window))
#define ADS_ENGINE_OPS_V1_3_STRUCT_SIZE sizeof(ads_engine_ops_v1_t)

enum {
    ADS_PROBE_MATCH_NONE = 0,
    ADS_PROBE_MATCH_EXTENSION_ONLY = 1,
    ADS_PROBE_MATCH_MAGIC = 2,
    ADS_PROBE_MATCH_CONTAINER_SPECIALIZED = 3
};

enum {
    ADS_LOCATOR_FILE_BYTE_RANGE = 1,
    ADS_LOCATOR_ARCHIVE_ENTRY = 2,
    ADS_LOCATOR_DOCUMENT_PAGE = 3,
    ADS_LOCATOR_SPREADSHEET_CELL = 4,
    ADS_LOCATOR_DB_CELL = 5,
    ADS_LOCATOR_JSON_PATH = 6,
    ADS_LOCATOR_DB_RECORD = 7
};

typedef struct ads_probe_info_v1_t {
    uint32_t struct_size;
    uint8_t has_tail;
    uint8_t has_total_len;
    uint8_t reserved[2];
    ads_slice_t head;
    ads_slice_t tail;
    const char* file_name_utf8;
    size_t file_name_len;
    const char* extension_utf8;
    size_t extension_len;
    const char* mime_hint_utf8;
    size_t mime_hint_len;
    uint64_t total_len;
} ads_probe_info_v1_t;

typedef struct ads_extractor_tier_score_v1_t {
    uint8_t supported;
    uint8_t probe_match;
    uint8_t confidence;
    uint8_t tier;
    uint16_t priority;
    uint16_t reserved;
} ads_extractor_tier_score_v1_t;

typedef struct ads_locator_segment_v1_t {
    uint32_t kind;
    uint32_t page_or_row;
    uint32_t col;
    uint8_t has_byte_range;
    uint8_t reserved[3];
    uint64_t start;
    uint64_t end;
    const char* primary_utf8;
    size_t primary_len;
    const char* secondary_utf8;
    size_t secondary_len;
    const char* schema_utf8;
    size_t schema_len;
    const char* column_utf8;
    size_t column_len;
    uint8_t pk_hash[16];
} ads_locator_segment_v1_t;

typedef struct ads_child_stream_v1_t {
    uint32_t struct_size;
    uint32_t reserved;
    void* child_ctx;
    ads_status_t (*write)(void* child_ctx, const uint8_t* ptr, size_t len);
    ads_status_t (*finish)(void* child_ctx);
    void (*abort)(void* child_ctx);
} ads_child_stream_v1_t;

typedef struct ads_record_field_v1_t {
    const char* name_utf8;
    size_t name_len;
    const char* value_utf8;
    size_t value_len;
    const ads_locator_segment_v1_t* locator_segments;
    size_t locator_segment_count;
} ads_record_field_v1_t;

typedef struct ads_extractor_source_v1_t {
    uint32_t struct_size;
    uint8_t has_total_len;
    uint8_t is_random_access;
    uint8_t reserved[2];
    void* source_ctx;
    uint64_t total_len;
    ads_status_t (*read)(
        void* source_ctx,
        uint8_t* out_buf,
        size_t max_bytes,
        size_t* out_read);
    ads_status_t (*read_at)(
        void* source_ctx,
        uint64_t offset,
        uint8_t* out_buf,
        size_t max_bytes,
        size_t* out_read);
} ads_extractor_source_v1_t;

typedef struct ads_mutable_slice_v1_t {
    uint8_t* ptr;
    size_t cap;
    size_t len;
} ads_mutable_slice_v1_t;

enum {
    ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES = 1024u * 1024u
};

enum {
    ADS_OFFSET_MAP_IDENTITY = 1,
    ADS_OFFSET_MAP_RUNS = 2
};

typedef struct ads_offset_map_entry_v1_2_t {
    uint64_t utf8_start;
    uint64_t utf8_end;
    uint64_t raw_start;
    uint8_t raw_unit_len;
    uint8_t utf8_unit_len;
    uint8_t reserved[6];
} ads_offset_map_entry_v1_2_t;

typedef struct ads_offset_map_v1_2_t {
    uint32_t struct_size;
    uint32_t kind;
    uint64_t raw_start;
    uint64_t raw_end;
    uint64_t utf8_len;
    const ads_offset_map_entry_v1_2_t* entries;
    size_t entry_count;
} ads_offset_map_v1_2_t;

#define ADS_OFFSET_MAP_V1_2_STRUCT_SIZE sizeof(ads_offset_map_v1_2_t)

typedef struct ads_locator_segment_v1_2_t {
    uint32_t struct_size;
    uint32_t kind;
    uint64_t page_or_row;
    uint64_t col;
    uint8_t has_byte_range;
    uint8_t reserved[7];
    uint64_t start;
    uint64_t end;
    const char* primary_utf8;
    size_t primary_len;
    const char* secondary_utf8;
    size_t secondary_len;
    const char* schema_utf8;
    size_t schema_len;
    const char* column_utf8;
    size_t column_len;
    uint8_t pk_hash[16];
} ads_locator_segment_v1_2_t;

#define ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE sizeof(ads_locator_segment_v1_2_t)

typedef struct ads_record_field_v1_2_t {
    uint32_t struct_size;
    uint32_t reserved;
    const char* name_utf8;
    size_t name_len;
    const char* value_utf8;
    size_t value_len;
    const ads_locator_segment_v1_2_t* locator_segments;
    size_t locator_segment_count;
    const ads_offset_map_v1_2_t* offset_map;
} ads_record_field_v1_2_t;

#define ADS_RECORD_FIELD_V1_2_STRUCT_SIZE sizeof(ads_record_field_v1_2_t)

/*
 * Pointer lifetime contract:
 * `format_name_utf8` and `supported_formats_utf8` remain valid for the lifetime of
 * `state` until `shutdown(state)` is called.
 */
typedef struct ads_extractor_capabilities_v1_2_t {
    uint32_t struct_size;
    uint8_t is_container;
    uint8_t supports_fast_scan;
    uint8_t supports_structured_records;
    uint8_t supports_random_access_striping;
    uint8_t requires_random_access;
    uint8_t supports_reveal_resolve;
    uint8_t reserved[6];
    const char* format_name_utf8;
    size_t format_name_len;
    const char* supported_formats_utf8;
    size_t supported_formats_len;
} ads_extractor_capabilities_v1_2_t;

#define ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE sizeof(ads_extractor_capabilities_v1_2_t)

enum {
    ADS_READ_PLAN_FULL = 0,
    ADS_READ_PLAN_FAST_SCAN = 1
};

#define ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE (1u << 0)

typedef struct ads_extract_context_v1_2_t {
    uint32_t struct_size;
    uint32_t read_plan_kind;
    uint64_t fast_scan_seed;
    uint64_t fast_scan_num_windows;
    uint64_t fast_scan_window_size;
    uint32_t max_depth;
    uint32_t current_depth;
    uint64_t max_entries;
    uint64_t max_expanded_bytes;
    uint64_t min_ratio_check_bytes;
    uint64_t max_expansion_ratio;
    uint32_t max_cpu_threads;
    uint32_t flags;
    const char* file_name_utf8;
    size_t file_name_len;
    const char* extension_utf8;
    size_t extension_len;
    const char* mime_hint_utf8;
    size_t mime_hint_len;
} ads_extract_context_v1_2_t;

#define ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE sizeof(ads_extract_context_v1_2_t)

enum {
    ADS_EXTRACT_OUTCOME_COMPLETED = 1,
    ADS_EXTRACT_OUTCOME_SKIPPED = 2,
    ADS_EXTRACT_OUTCOME_ESCALATE = 3
};

enum {
    ADS_SKIP_REASON_NONE = 0,
    ADS_SKIP_REASON_ENCRYPTED = 1,
    ADS_SKIP_REASON_BINARY_UNSUPPORTED = 2,
    ADS_SKIP_REASON_PRE_SCAN_FILTERED = 3,
    ADS_SKIP_REASON_UNCHANGED_INCREMENTAL = 4,
    ADS_SKIP_REASON_ESCALATION_UNAVAILABLE = 5
};

enum {
    ADS_ESCALATE_REASON_NONE = 0,
    ADS_ESCALATE_REASON_ENCRYPTED = 1,
    ADS_ESCALATE_REASON_UNSUPPORTED_FILTER = 2,
    ADS_ESCALATE_REASON_UNMAPPABLE_FONT = 3,
    ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY = 4,
    ADS_ESCALATE_REASON_XFA_FORM = 5,
    ADS_ESCALATE_REASON_COMPLEX_LAYOUT = 6,
    ADS_ESCALATE_REASON_CORRUPT_STRUCTURE = 7,
    ADS_ESCALATE_REASON_FORMAT_SPECIFIC = 8
};

/*
 * Pointer lifetime contract:
 * `encoding_utf8`, `detected_format_utf8`, and `detail_utf8` remain valid until the
 * next call to any method of this plugin on the same thread, or until `shutdown(state)`
 * or thread exit. The host MUST copy these strings immediately before the next call.
 */
typedef struct ads_extract_outcome_v1_2_t {
    uint32_t struct_size;
    uint32_t kind;
    uint8_t estimated;
    uint8_t reserved[3];
    uint32_t skip_reason_code;
    uint32_t escalate_reason_code;
    uint32_t reserved2;
    const char* encoding_utf8;
    size_t encoding_len;
    const char* detected_format_utf8;
    size_t detected_format_len;
    const char* detail_utf8;
    size_t detail_len;
} ads_extract_outcome_v1_2_t;

#define ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE sizeof(ads_extract_outcome_v1_2_t)

typedef struct ads_extractor_sink_v1_t {
    uint32_t struct_size;
    uint32_t reserved;
    void* sink_ctx;
    ads_status_t (*emit_chunk)(
        void* sink_ctx,
        const uint8_t* utf8_ptr,
        size_t utf8_len,
        uint64_t base_offset,
        uint8_t has_base_offset,
        const char* encoding_utf8,
        size_t encoding_len);
    ads_status_t (*push_locator)(
        void* sink_ctx,
        const ads_locator_segment_v1_t* segment);
    void (*pop_locator)(void* sink_ctx);
    ads_status_t (*open_child_stream)(
        void* sink_ctx,
        const char* entry_path_utf8,
        size_t entry_path_len,
        uint64_t known_len,
        uint8_t has_known_len,
        const ads_locator_segment_v1_t* locator,
        ads_child_stream_v1_t* out_child);
    ads_status_t (*emit_record_batch)(
        void* sink_ctx,
        const ads_record_field_v1_t* fields,
        size_t field_count);
    ads_status_t (*escalate)(
        void* sink_ctx,
        uint32_t reason_code,
        const char* detail_utf8,
        size_t detail_len);
    uint8_t (*check_cancelled)(void* sink_ctx);
    /* v1.2 tail */
    ads_status_t (*emit_chunk_v2)(
        void* sink_ctx,
        const uint8_t* utf8_ptr,
        size_t utf8_len,
        uint64_t base_offset,
        uint8_t has_base_offset,
        const char* encoding_utf8,
        size_t encoding_len,
        const ads_offset_map_v1_2_t* offset_map);
    ads_status_t (*push_locator_v2)(
        void* sink_ctx,
        const ads_locator_segment_v1_2_t* segment);
    ads_status_t (*open_child_stream_v2)(
        void* sink_ctx,
        const char* entry_path_utf8,
        size_t entry_path_len,
        uint64_t known_len,
        uint8_t has_known_len,
        const ads_locator_segment_v1_2_t* locator,
        const char* mime_hint_utf8,
        size_t mime_hint_len,
        ads_child_stream_v1_t* out_child);
    ads_status_t (*emit_record_batch_v2)(
        void* sink_ctx,
        const ads_record_field_v1_2_t* fields,
        size_t field_count);
    ads_status_t (*emit_progress)(
        void* sink_ctx,
        uint64_t scanned_bytes_delta,
        const char* structural_unit_utf8,
        size_t structural_unit_len,
        uint64_t current,
        uint8_t has_total,
        uint64_t total);
    ads_status_t (*skip)(
        void* sink_ctx,
        uint32_t reason_code);
} ads_extractor_sink_v1_t;

#define ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE \
    (offsetof(ads_extractor_sink_v1_t, check_cancelled) + sizeof(((ads_extractor_sink_v1_t*)0)->check_cancelled))
#define ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE sizeof(ads_extractor_sink_v1_t)

typedef struct ads_extractor_ops_v1_t {
    uint32_t struct_size;
    ads_status_t (*probe)(
        void* state,
        const ads_probe_info_v1_t* probe_info,
        ads_extractor_tier_score_v1_t* out_tier_score);
    ads_status_t (*extract_stream)(
        void* state,
        const ads_host_api_v1_t* host,
        const ads_extractor_source_v1_t* source,
        const ads_extractor_sink_v1_t* sink);
    /* v1.2 tail */
    ads_status_t (*get_capabilities)(
        void* state,
        ads_extractor_capabilities_v1_2_t* out_caps);
    ads_status_t (*extract_stream_v2)(
        void* state,
        const ads_host_api_v1_t* host,
        const ads_extractor_source_v1_t* source,
        const ads_extract_context_v1_2_t* ctx,
        const ads_extractor_sink_v1_t* sink,
        ads_extract_outcome_v1_2_t* out_outcome);
    ads_status_t (*resolve_locator_text)(
        void* state,
        const ads_host_api_v1_t* host,
        const ads_extractor_source_v1_t* source,
        const ads_locator_segment_v1_2_t* segments,
        size_t segment_count,
        ads_mutable_slice_v1_t* out_json_buf);
    ads_status_t (*resolve_archive_entry)(
        void* state,
        const ads_host_api_v1_t* host,
        const ads_extractor_source_v1_t* source,
        const char* entry_path_utf8,
        size_t entry_path_len,
        const ads_child_stream_v1_t* out_child_stream);
} ads_extractor_ops_v1_t;

#define ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE \
    (offsetof(ads_extractor_ops_v1_t, extract_stream) + sizeof(((ads_extractor_ops_v1_t*)0)->extract_stream))
#define ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE sizeof(ads_extractor_ops_v1_t)

enum {
    ADS_CONNECTOR_OPEN_READ = 1,
    ADS_CONNECTOR_OPEN_RECORD_STREAM = 2,
    ADS_CONNECTOR_OPEN_RANDOM_ACCESS = 3
};

typedef struct ads_discovered_object_v1_t {
    uint32_t struct_size;
    uint8_t has_mtime_ns;
    uint8_t has_content_sha256;
    uint8_t reserved[2];
    uint64_t total_bytes;
    int64_t mtime_ns;
    const char* uri_utf8;
    size_t uri_len;
    const char* source_id_utf8;
    size_t source_id_len;
    const char* file_name_utf8;
    size_t file_name_len;
    const char* extension_utf8;
    size_t extension_len;
    const char* mime_hint_utf8;
    size_t mime_hint_len;
    const char* opaque_key_utf8;
    size_t opaque_key_len;
    const char* etag_or_inode_utf8;
    size_t etag_or_inode_len;
    uint8_t content_sha256[32];
} ads_discovered_object_v1_t;

typedef struct ads_discover_callbacks_v1_t {
    uint32_t struct_size;
    uint32_t reserved;
    void* ctx;
    ads_status_t (*on_object)(void* ctx, const ads_discovered_object_v1_t* obj);
    ads_status_t (*on_skipped)(void* ctx, uint64_t bytes, uint32_t skip_reason_code);
    ads_status_t (*on_error)(
        void* ctx,
        const char* uri_utf8,
        size_t uri_len,
        uint32_t error_kind_code,
        const char* message_utf8,
        size_t message_len);
    uint8_t (*check_cancelled)(void* ctx);
} ads_discover_callbacks_v1_t;

typedef struct ads_record_row_v1_t {
    const ads_record_field_v1_t* fields;
    size_t field_count;
} ads_record_row_v1_t;

#define ADS_CONNECTOR_CAP_RECORD_STREAM      (1u << 0)
#define ADS_CONNECTOR_CAP_BYTE_READ          (1u << 1)
#define ADS_CONNECTOR_CAP_RANDOM_ACCESS      (1u << 2)
#define ADS_CONNECTOR_CAP_WRITE_BACK         (1u << 3)
#define ADS_CONNECTOR_CAP_CURSOR_RESUME      (1u << 4)
#define ADS_CONNECTOR_CAP_TEST_CONNECTION    (1u << 5)
#define ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN (1u << 6)
#define ADS_CONNECTOR_CAP_LIST_CHILDREN      (1u << 7)
#define ADS_CONNECTOR_CAP_MULTI_ROOT         (1u << 8)

/*
 * Pointer lifetime & struct_size contract:
 * - On input, the host zeroes `*out_caps` (setting `struct_size` to either `0` or
 *   `ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE`); on output, the plugin writes
 *   `struct_size = ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE`.
 * - `uri_schemes_utf8` (semicolon-separated schemes) remains valid for the lifetime of `state`
 *   until `shutdown(state)` is called.
 */
typedef struct ads_connector_capabilities_v1_4_t {
    uint32_t struct_size;
    uint32_t cap_flags;
    uint32_t max_concurrent_opens;
    uint32_t reserved;
    const char* uri_schemes_utf8;
    size_t uri_schemes_len;
} ads_connector_capabilities_v1_4_t;

#define ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE sizeof(ads_connector_capabilities_v1_4_t)

typedef struct ads_connector_discover_ctx_v1_4_t {
    uint32_t struct_size;
    uint32_t read_plan_kind;
    uint64_t max_file_size_bytes;
    const char* include_globs_json_utf8;
    size_t include_globs_json_len;
    const char* exclude_globs_json_utf8;
    size_t exclude_globs_json_len;
    /* v1.5 tail */
    const char* selected_roots_json_utf8;
    size_t selected_roots_json_len;
} ads_connector_discover_ctx_v1_4_t;

#define ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE \
    (offsetof(ads_connector_discover_ctx_v1_4_t, exclude_globs_json_len) + sizeof(((ads_connector_discover_ctx_v1_4_t*)0)->exclude_globs_json_len))
#define ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE sizeof(ads_connector_discover_ctx_v1_4_t)

/*
 * Pointer lifetime contract:
 * `cancel_ctx` MUST live in pinned/heap state inside the host handle until `close_object(state, handle)`
 * returns (never on the stack). On cooperative cancellation, the plugin returns `ADS_ERR_CANCELLED`.
 */
typedef struct ads_connector_open_opts_v1_4_t {
    uint32_t struct_size;
    uint32_t mode;
    uint32_t read_plan_kind;
    uint32_t reserved;
    uint64_t fast_scan_max_rows;
    uint64_t fast_scan_max_bytes;
    const char* resume_cursor_utf8;
    size_t resume_cursor_len;
    void* cancel_ctx;
    uint8_t (*check_cancelled)(void* cancel_ctx);
} ads_connector_open_opts_v1_4_t;

#define ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE sizeof(ads_connector_open_opts_v1_4_t)

/*
 * Pointer lifetime & struct_size contract:
 * - On input, the host zeroes `*out_meta` (setting `struct_size` to either `0` or
 *   `ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE`); on output, the plugin writes
 *   `struct_size = ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE`.
 * - `etag_or_inode_utf8` and `content_type_utf8` are captured atomically from the open READ handle
 *   and remain valid until the next call on `handle` or `close_object`; the host MUST copy immediately.
 */
typedef struct ads_connector_object_meta_v1_4_t {
    uint32_t struct_size;
    uint8_t has_total_len;
    uint8_t has_mtime_ns;
    uint8_t supports_random_access;
    uint8_t reserved;
    uint64_t total_len;
    int64_t mtime_ns;
    const char* etag_or_inode_utf8;
    size_t etag_or_inode_len;
    const char* content_type_utf8;
    size_t content_type_len;
} ads_connector_object_meta_v1_4_t;

#define ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE sizeof(ads_connector_object_meta_v1_4_t)

typedef struct ads_record_row_v1_4_t {
    uint32_t struct_size;
    uint32_t reserved;
    const ads_record_field_v1_2_t* fields;
    size_t field_count;
} ads_record_row_v1_4_t;

#define ADS_RECORD_ROW_V1_4_STRUCT_SIZE sizeof(ads_record_row_v1_4_t)

typedef struct ads_connector_write_req_v1_4_t {
    uint32_t struct_size;
    uint8_t has_expected_mtime_ns;
    uint8_t has_expected_size_bytes;
    uint8_t has_expected_etag;
    uint8_t has_content_sha256;
    uint8_t create_backup_copy;
    uint8_t reserved[7];
    uint64_t total_bytes;
    uint64_t expected_size_bytes;
    int64_t expected_mtime_ns;
    uint8_t content_sha256[32];
    const char* opaque_key_utf8;
    size_t opaque_key_len;
    const char* expected_etag_utf8;
    size_t expected_etag_len;
    const char* content_type_utf8;
    size_t content_type_len;
    const char* backup_ext_utf8;
    size_t backup_ext_len;
    void* reader_ctx;
    ads_status_t (*read)(
        void* reader_ctx,
        uint8_t* out_buf,
        size_t max_bytes,
        size_t* out_read);
    uint8_t (*check_cancelled)(void* reader_ctx);
} ads_connector_write_req_v1_4_t;

#define ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE sizeof(ads_connector_write_req_v1_4_t)

/*
 * Pre-population & no-retry-after-mutation contract:
 * - Because `new_etag_buf` and `backup_uri_buf` are caller-provided in-out buffers, the host MUST
 *   pre-populate `out_result->struct_size = ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE` on input
 *   (a smaller or zero `struct_size` returns `ADS_ERR_INVALID_STRUCT_SIZE`).
 * - The plugin MUST validate `backup_uri_buf.cap` strictly BEFORE any remote mutation (returning
 *   `ADS_ERR_BUFFER_TOO_SMALL` safely before mutating). After committing the write, returning
 *   `ADS_ERR_BUFFER_TOO_SMALL` is FORBIDDEN: if `new_etag` exceeds `new_etag_buf.cap`, the plugin
 *   writes a prefix ending on a valid UTF-8 character boundary, sets `new_etag_truncated = 1`,
 *   and returns `ADS_OK`.
 */
typedef struct ads_connector_write_result_v1_4_t {
    uint32_t struct_size;
    uint8_t has_new_mtime_ns;
    uint8_t has_new_sha256;
    uint8_t new_etag_truncated;
    uint8_t reserved;
    uint64_t new_size_bytes;
    int64_t new_mtime_ns;
    ads_mutable_slice_v1_t new_etag_buf;
    ads_mutable_slice_v1_t backup_uri_buf;
    uint8_t new_content_sha256[32];
} ads_connector_write_result_v1_4_t;

#define ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE sizeof(ads_connector_write_result_v1_4_t)

enum {
    ADS_CONNECTOR_CHILD_KIND_DIR = 1,
    ADS_CONNECTOR_CHILD_KIND_PREFIX = 2,
    ADS_CONNECTOR_CHILD_KIND_BUCKET = 3,
    ADS_CONNECTOR_CHILD_KIND_SCHEMA = 4,
    ADS_CONNECTOR_CHILD_KIND_TABLE = 5,
    ADS_CONNECTOR_CHILD_KIND_COLLECTION = 6,
    ADS_CONNECTOR_CHILD_KIND_FILE = 7,
    ADS_CONNECTOR_CHILD_KIND_DATABASE = 8
};

enum {
    ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN = 0,
    ADS_CONNECTOR_HAS_CHILDREN_FALSE = 1,
    ADS_CONNECTOR_HAS_CHILDREN_TRUE = 2
};

typedef struct ads_connector_child_entry_v1_5_t {
    uint32_t struct_size;
    uint32_t entry_kind;
    uint8_t has_children_hint;
    uint8_t has_item_count_hint;
    uint8_t has_size_bytes;
    uint8_t _reserved0;
    uint32_t _reserved1;
    uint64_t item_count_hint;
    uint64_t size_bytes;
    const char* opaque_key_utf8;
    size_t opaque_key_len;
    const char* display_name_utf8;
    size_t display_name_len;
} ads_connector_child_entry_v1_5_t;

#define ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE sizeof(ads_connector_child_entry_v1_5_t)

typedef struct ads_connector_list_req_v1_5_t {
    uint32_t struct_size;
    uint32_t page_size;
    const char* parent_key_utf8;
    size_t parent_key_len;
    const char* prefix_filter_utf8;
    size_t prefix_filter_len;
    const char* cursor_utf8;
    size_t cursor_len;
    void* cancel_ctx;
    uint8_t (*check_cancelled)(void* cancel_ctx);
} ads_connector_list_req_v1_5_t;

#define ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE sizeof(ads_connector_list_req_v1_5_t)

typedef struct ads_connector_list_callbacks_v1_5_t {
    uint32_t struct_size;
    uint32_t _reserved;
    void* ctx;
    uint8_t (*on_entry)(void* ctx, const ads_connector_child_entry_v1_5_t* entry);
    void (*on_page_end)(
        void* ctx,
        const char* next_cursor_utf8,
        size_t next_cursor_len,
        uint8_t truncated);
} ads_connector_list_callbacks_v1_5_t;

#define ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE sizeof(ads_connector_list_callbacks_v1_5_t)

typedef struct ads_connector_ops_v1_t {
    uint32_t struct_size;
    ads_status_t (*discover)(
        void* state,
        const ads_discover_callbacks_v1_t* discover_cb);
    ads_status_t (*open_object)(
        void* state,
        const char* opaque_key_utf8,
        size_t opaque_key_len,
        uint32_t mode,
        void** out_handle);
    ads_status_t (*next_row_batch)(
        void* state,
        void* handle,
        const ads_record_row_v1_t** out_rows,
        size_t* out_row_count);
    void (*close_object)(void* state, void* handle);
    ads_status_t (*fetch_locator_slice)(
        void* state,
        const char* uri_utf8,
        size_t uri_len,
        const uint8_t* segments_json,
        size_t segments_json_len,
        ads_mutable_slice_v1_t* out_buf);
    /* v1.4 tail */
    ads_status_t (*get_capabilities)(
        void* state,
        ads_connector_capabilities_v1_4_t* out_caps);
    ads_status_t (*test_connection)(
        void* state,
        const ads_host_api_v1_t* host,
        void* cancel_ctx,
        uint8_t (*check_cancelled)(void* cancel_ctx),
        ads_mutable_slice_v1_t* out_detail_utf8);
    ads_status_t (*discover_v2)(
        void* state,
        const ads_host_api_v1_t* host,
        const ads_connector_discover_ctx_v1_4_t* ctx,
        const ads_discover_callbacks_v1_t* discover_cb);
    ads_status_t (*open_object_v2)(
        void* state,
        const ads_host_api_v1_t* host,
        const char* opaque_key_utf8,
        size_t opaque_key_len,
        const ads_connector_open_opts_v1_4_t* opts,
        void** out_handle);
    ads_status_t (*get_object_meta)(
        void* state,
        void* handle,
        ads_connector_object_meta_v1_4_t* out_meta);
    ads_status_t (*read_bytes)(
        void* state,
        void* handle,
        uint8_t* out_buf,
        size_t max_bytes,
        size_t* out_read);
    ads_status_t (*read_bytes_at)(
        void* state,
        void* handle,
        uint64_t offset,
        uint8_t* out_buf,
        size_t max_bytes,
        size_t* out_read);
    ads_status_t (*next_row_batch_v2)(
        void* state,
        void* handle,
        const ads_record_row_v1_4_t** out_rows,
        size_t* out_row_count,
        const char** out_cursor_utf8,
        size_t* out_cursor_len);
    ads_status_t (*write_object)(
        void* state,
        const ads_host_api_v1_t* host,
        const ads_connector_write_req_v1_4_t* req,
        ads_connector_write_result_v1_4_t* out_result);
    ads_status_t (*resolve_uri_to_key)(
        void* state,
        const char* uri_utf8,
        size_t uri_len,
        ads_mutable_slice_v1_t* out_opaque_key);
    /* v1.5 tail */
    ads_status_t (*list_children)(
        void* state,
        const ads_host_api_v1_t* host,
        const ads_connector_list_req_v1_5_t* req,
        const ads_connector_list_callbacks_v1_5_t* cb);
} ads_connector_ops_v1_t;

#define ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE \
    (offsetof(ads_connector_ops_v1_t, fetch_locator_slice) + sizeof(((ads_connector_ops_v1_t*)0)->fetch_locator_slice))
#define ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE \
    (offsetof(ads_connector_ops_v1_t, resolve_uri_to_key) + sizeof(((ads_connector_ops_v1_t*)0)->resolve_uri_to_key))
#define ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE sizeof(ads_connector_ops_v1_t)

typedef struct ads_export_sink_v1_t {
    uint32_t struct_size;
    uint32_t reserved;
    void* sink_ctx;
    ads_status_t (*write)(void* sink_ctx, const uint8_t* ptr, size_t len);
    ads_status_t (*flush)(void* sink_ctx);
    /* v1.2 tail */
    uint8_t (*check_cancelled)(void* sink_ctx);
} ads_export_sink_v1_t;

#define ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE \
    (offsetof(ads_export_sink_v1_t, flush) + sizeof(((ads_export_sink_v1_t*)0)->flush))
#define ADS_EXPORT_SINK_V1_2_STRUCT_SIZE sizeof(ads_export_sink_v1_t)

typedef struct ads_export_object_v1_t {
    uint32_t struct_size;
    uint32_t reserved;
    uint64_t object_id;
    const char* source_uri_utf8;
    size_t source_uri_len;
    const char* format_utf8;
    size_t format_len;
    uint64_t total_bytes;
    uint64_t finding_count;
} ads_export_object_v1_t;

enum {
    ADS_EXPORT_OBJECT_STATUS_AFFECTED = 1,
    ADS_EXPORT_OBJECT_STATUS_CLEAN = 2,
    ADS_EXPORT_OBJECT_STATUS_SKIPPED = 3,
    ADS_EXPORT_OBJECT_STATUS_ERRORED = 4
};

typedef struct ads_export_object_v1_2_t {
    uint32_t struct_size;
    uint32_t status;
    uint64_t object_id;
    const char* source_uri_utf8;
    size_t source_uri_len;
    const char* format_utf8;
    size_t format_len;
    uint64_t total_bytes;
    uint64_t finding_count;
    uint64_t scanned_bytes;
    uint64_t distinct_value_count;
    const char* skip_reason_utf8;
    size_t skip_reason_len;
    const char* error_message_utf8;
    size_t error_message_len;
} ads_export_object_v1_2_t;

#define ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE sizeof(ads_export_object_v1_2_t)

typedef struct ads_export_finding_v1_t {
    uint32_t struct_size;
    uint16_t severity;
    uint16_t confidence_bp;
    uint64_t object_id;
    const char* source_uri_utf8;
    size_t source_uri_len;
    const char* format_utf8;
    size_t format_len;
    const char* detector_key_utf8;
    size_t detector_key_len;
    const char* detector_name_utf8;
    size_t detector_name_len;
    const char* category_utf8;
    size_t category_len;
    const char* jurisdiction_utf8;
    size_t jurisdiction_len;
    const char* masked_preview_utf8;
    size_t masked_preview_len;
    const char* locator_utf8;
    size_t locator_len;
    const char* sanitized_context_utf8;
    size_t sanitized_context_len;
    const char* raw_value_utf8;
    size_t raw_value_len;
    uint32_t reveal_status;
    uint32_t reserved;
} ads_export_finding_v1_t;

typedef struct ads_export_finding_v1_2_t {
    uint32_t struct_size;
    uint16_t severity;
    uint16_t confidence_bp;
    uint64_t object_id;
    const char* source_uri_utf8;
    size_t source_uri_len;
    const char* format_utf8;
    size_t format_len;
    const char* detector_key_utf8;
    size_t detector_key_len;
    const char* detector_name_utf8;
    size_t detector_name_len;
    const char* category_utf8;
    size_t category_len;
    const char* jurisdiction_utf8;
    size_t jurisdiction_len;
    const char* masked_preview_utf8;
    size_t masked_preview_len;
    const char* locator_utf8;
    size_t locator_len;
    const char* sanitized_context_utf8;
    size_t sanitized_context_len;
    const char* raw_value_utf8;
    size_t raw_value_len;
    uint32_t reveal_status;
    uint32_t reserved;
    const char* value_hmac_utf8;
    size_t value_hmac_len;
} ads_export_finding_v1_2_t;

#define ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE sizeof(ads_export_finding_v1_2_t)

typedef struct ads_export_distinct_v1_t {
    uint32_t struct_size;
    uint16_t severity;
    uint16_t reserved;
    uint64_t total_count;
    uint64_t affected_object_count;
    const char* detector_key_utf8;
    size_t detector_key_len;
    const char* detector_name_utf8;
    size_t detector_name_len;
    const char* category_utf8;
    size_t category_len;
    const char* masked_preview_utf8;
    size_t masked_preview_len;
    const char* raw_value_utf8;
    size_t raw_value_len;
    uint32_t reveal_status;
    uint32_t reserved2;
} ads_export_distinct_v1_t;

typedef struct ads_export_distinct_v1_2_t {
    uint32_t struct_size;
    uint16_t severity;
    uint16_t reserved;
    uint64_t total_count;
    uint64_t affected_object_count;
    const char* detector_key_utf8;
    size_t detector_key_len;
    const char* detector_name_utf8;
    size_t detector_name_len;
    const char* category_utf8;
    size_t category_len;
    const char* masked_preview_utf8;
    size_t masked_preview_len;
    const char* raw_value_utf8;
    size_t raw_value_len;
    uint32_t reveal_status;
    uint32_t reserved2;
    const char* value_hmac_utf8;
    size_t value_hmac_len;
} ads_export_distinct_v1_2_t;

#define ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE sizeof(ads_export_distinct_v1_2_t)

typedef struct ads_exporter_ops_v1_t {
    uint32_t struct_size;
    uint8_t supports_streaming;
    uint8_t reserved[3];
    const char* format_id_utf8;
    ads_status_t (*begin_export)(
        void* state,
        const uint8_t* meta_json,
        size_t meta_json_len,
        const ads_export_sink_v1_t* sink_write_cb,
        void** out_export_ctx);
    ads_status_t (*write_object)(
        void* state,
        void* export_ctx,
        const ads_export_object_v1_t* object);
    ads_status_t (*write_finding)(
        void* state,
        void* export_ctx,
        const ads_export_finding_v1_t* finding);
    ads_status_t (*write_distinct)(
        void* state,
        void* export_ctx,
        const ads_export_distinct_v1_t* distinct);
    ads_status_t (*finish_export)(void* state, void* export_ctx);
    /* v1.2 tail */
    ads_status_t (*begin_export_v2)(
        void* state,
        const ads_host_api_v1_t* host,
        const uint8_t* meta_json,
        size_t meta_json_len,
        const ads_export_sink_v1_t* sink_write_cb,
        void** out_export_ctx);
    ads_status_t (*write_object_v2)(
        void* state,
        void* export_ctx,
        const ads_export_object_v1_2_t* object);
    ads_status_t (*write_finding_v2)(
        void* state,
        void* export_ctx,
        const ads_export_finding_v1_2_t* finding);
    ads_status_t (*write_distinct_v2)(
        void* state,
        void* export_ctx,
        const ads_export_distinct_v1_2_t* distinct);
    void (*abort_export)(void* state, void* export_ctx);
} ads_exporter_ops_v1_t;

#define ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE \
    (offsetof(ads_exporter_ops_v1_t, finish_export) + sizeof(((ads_exporter_ops_v1_t*)0)->finish_export))
#define ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE sizeof(ads_exporter_ops_v1_t)

typedef struct ads_plugin_descriptor_v1_t {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t kind;
    uint32_t flags;
    const char* id_utf8;
    const char* version_utf8;
    ads_status_t (*init)(
        const ads_host_api_v1_t* host,
        const uint8_t* cfg_json,
        size_t cfg_len,
        void** out_state);
    void (*shutdown)(void* state);
    const void* ops;
} ads_plugin_descriptor_v1_t;

#define ADS_PLUGIN_MIN_V1_STRUCT_SIZE sizeof(ads_plugin_descriptor_v1_t)

/**
 * Native plugin entrypoint for ADS_ABI_V1.
 *
 * Pre-population contract:
 * Before calling `ads_plugin_entry_v1`, the host zeroes `*out_desc` and sets
 * `out_desc->abi_version = ADS_ABI_V1` and `out_desc->struct_size = sizeof(*out_desc)`
 * so the plugin knows the host buffer capacity and writes at most
 * `min(host_cap, plugin_struct_size)` bytes.
 */
typedef ads_status_t (*ads_plugin_entry_v1_fn)(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc);

ads_status_t ads_plugin_entry_v1(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc);

#ifdef __cplusplus
}
#endif

#endif /* ADS_PLUGIN_H */
