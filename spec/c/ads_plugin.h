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
    ADS_ABI_V1 = 1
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
} ads_host_api_v1_t;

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
