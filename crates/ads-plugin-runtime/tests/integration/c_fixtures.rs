use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use tempfile::TempDir;

struct CompiledFixtures {
    _dir: TempDir,
    extractor_so: PathBuf,
    exporter_so: PathBuf,
    validator_so: PathBuf,
    analyzer_so: PathBuf,
}

static FIXTURES: OnceLock<CompiledFixtures> = OnceLock::new();

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn compile_c_cdylib(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src_path = dir.join(format!("{name}.c"));
    std::fs::write(&src_path, source).expect("write c fixture");

    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else if cfg!(windows) {
        "dll"
    } else {
        "so"
    };
    let out_path = dir.join(format!("lib{name}.{ext}"));
    let include_dir = repo_root().join("spec").join("c");

    let mut cmd = Command::new("cc");
    cmd.arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-shared")
        .arg("-fPIC")
        .arg("-I")
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path);

    let output = cmd.output().expect("invoke cc to compile C test plugin");
    assert!(
        output.status.success(),
        "cc failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    out_path
}

fn fixtures() -> &'static CompiledFixtures {
    FIXTURES.get_or_init(|| {
        let dir = TempDir::new().expect("tempdir for C fixtures");
        let extractor_so = compile_c_cdylib(dir.path(), "test_extractor_v1_2", EXTRACTOR_C);
        let exporter_so = compile_c_cdylib(dir.path(), "test_exporter_v1_2", EXPORTER_C);
        let validator_so = compile_c_cdylib(dir.path(), "test_validator_v1_1", VALIDATOR_C);
        let analyzer_so = compile_c_cdylib(dir.path(), "test_analyzer_v1_1", ANALYZER_C);
        CompiledFixtures {
            _dir: dir,
            extractor_so,
            exporter_so,
            validator_so,
            analyzer_so,
        }
    })
}

pub fn extractor_cdylib_path() -> &'static Path {
    &fixtures().extractor_so
}

pub fn exporter_cdylib_path() -> &'static Path {
    &fixtures().exporter_so
}

pub fn validator_cdylib_path() -> &'static Path {
    &fixtures().validator_so
}

pub fn analyzer_cdylib_path() -> &'static Path {
    &fixtures().analyzer_so
}

const EXTRACTOR_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    char module_dir[1024];
    char shutdown_marker[1024];
} extractor_state_t;

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static void parse_marker_path(const uint8_t* cfg, size_t cfg_len, char* out, size_t out_cap) {
    out[0] = '\0';
    if (!cfg || cfg_len == 0 || cfg_len >= 900) return;
    char buf[1024];
    memcpy(buf, cfg, cfg_len);
    buf[cfg_len] = '\0';
    const char* key = "\"shutdown_marker\":\"";
    const char* p = strstr(buf, key);
    if (!p) return;
    p += strlen(key);
    const char* end = strchr(p, '"');
    if (!end) return;
    size_t n = (size_t)(end - p);
    if (n >= out_cap) n = out_cap - 1;
    memcpy(out, p, n);
    out[n] = '\0';
}

static ads_status_t ext_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    extractor_state_t* st = (extractor_state_t*)calloc(1, sizeof(extractor_state_t));
    if (!st) return ADS_ERR_RESOURCE_LIMIT;

    if (host && host->struct_size >= ADS_HOST_API_V1_2_STRUCT_SIZE && host->module_dir_utf8 && host->module_dir_len > 0) {
        size_t n = host->module_dir_len;
        if (n >= sizeof(st->module_dir)) n = sizeof(st->module_dir) - 1;
        memcpy(st->module_dir, host->module_dir_utf8, n);
        st->module_dir[n] = '\0';
    }
    parse_marker_path(cfg_json, cfg_len, st->shutdown_marker, sizeof(st->shutdown_marker));

    if (host && host->alloc && host->free) {
        void* tmp = host->alloc(host->host_ctx, 256, 16);
        if (tmp) {
            memset(tmp, 0x42, 256);
            host->free(host->host_ctx, tmp, 256, 16);
        }
    }
    if (host && host->log) {
        const char* msg = "extractor_init_ok";
        host->log(host->host_ctx, 1, (const uint8_t*)msg, strlen(msg));
    }

    *out_state = st;
    return ADS_OK;
}

static void ext_shutdown(void* state) {
    extractor_state_t* st = (extractor_state_t*)state;
    if (!st) return;
    if (st->shutdown_marker[0] != '\0') {
        FILE* f = fopen(st->shutdown_marker, "wb");
        if (f) {
            fprintf(f, "shutdown-ok|%s", st->module_dir);
            fclose(f);
        }
    }
    free(st);
}

static ads_status_t ext_get_caps(void* state, ads_extractor_capabilities_v1_2_t* out_caps) {
    (void)state;
    if (!out_caps) return ADS_ERR_INVALID_ARGUMENT;
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->struct_size = ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE;
    out_caps->is_container = 1;
    out_caps->supports_fast_scan = 1;
    out_caps->supports_structured_records = 1;
    out_caps->supports_random_access_striping = 0;
    out_caps->requires_random_access = 1;
    out_caps->supports_reveal_resolve = 1;
    out_caps->format_name_utf8 = "testfmt";
    out_caps->format_name_len = 7;
    out_caps->supported_formats_utf8 = "testfmt;altfmt";
    out_caps->supported_formats_len = 14;
    return ADS_OK;
}

static ads_status_t ext_probe(
    void* state,
    const ads_probe_info_v1_t* info,
    ads_extractor_tier_score_v1_t* out_score
) {
    (void)state;
    if (!info || !out_score) return ADS_ERR_INVALID_ARGUMENT;
    memset(out_score, 0, sizeof(*out_score));
    out_score->tier = 150;
    out_score->priority = 100;
    if (info->head.len >= 7 && memcmp(info->head.ptr, "TESTFMT", 7) == 0) {
        out_score->supported = 1;
        out_score->probe_match = ADS_PROBE_MATCH_MAGIC;
        out_score->confidence = 95;
    }
    return ADS_OK;
}

static ads_status_t ext_extract_v1(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_extractor_sink_v1_t* sink
) {
    (void)state;
    (void)host;
    (void)source;
    const char* txt = "v1-fallback";
    return sink->emit_chunk(sink->sink_ctx, (const uint8_t*)txt, strlen(txt), 0, 1, "utf-8", 5);
}

static int name_eq(const ads_extract_context_v1_2_t* ctx, const char* s) {
    size_t n = strlen(s);
    if (!ctx) return 0;
    if (ctx->file_name_utf8 && ctx->file_name_len == n && memcmp(ctx->file_name_utf8, s, n) == 0) {
        return 1;
    }
    if (ctx->extension_utf8 && ctx->extension_len == n && memcmp(ctx->extension_utf8, s, n) == 0) {
        return 1;
    }
    return 0;
}

static ads_status_t ext_extract_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_extract_context_v1_2_t* ctx,
    const ads_extractor_sink_v1_t* sink,
    ads_extract_outcome_v1_2_t* out_outcome
) {
    extractor_state_t* st = (extractor_state_t*)state;
    (void)host;
    if (!source || !sink || !out_outcome) return ADS_ERR_INVALID_ARGUMENT;
    memset(out_outcome, 0, sizeof(*out_outcome));
    out_outcome->struct_size = ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE;

    if (name_eq(ctx, "hang")) {
        for (;;) {
            sleep_ms(50);
        }
    }
    if (name_eq(ctx, "crash")) {
        abort();
    }
    if (name_eq(ctx, "cancel_wait")) {
        for (int i = 0; i < 200; ++i) {
            if (sink->check_cancelled && sink->check_cancelled(sink->sink_ctx)) {
                out_outcome->kind = ADS_EXTRACT_OUTCOME_SKIPPED;
                out_outcome->skip_reason_code = ADS_SKIP_REASON_NONE;
                return ADS_OK;
            }
            sleep_ms(15);
        }
        return ADS_ERR_RESOURCE_LIMIT;
    }
    if (name_eq(ctx, "slow_heartbeat")) {
        for (int step = 1; step <= 4; ++step) {
            sleep_ms(40);
            if (sink->emit_progress) {
                ads_status_t rc = sink->emit_progress(sink->sink_ctx, 10, "pages", 5, (uint64_t)step, 1, 4);
                if (rc != ADS_OK) return rc;
            }
        }
        const char* txt = "heartbeat-ok";
        ads_status_t rc = sink->emit_chunk_v2(sink->sink_ctx, (const uint8_t*)txt, strlen(txt), 0, 1, "utf-8", 5, NULL);
        if (rc != ADS_OK) return rc;
        out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
        return ADS_OK;
    }
    if (name_eq(ctx, "sleep_then_ok")) {
        sleep_ms(120);
        const char* txt = "queue-ok";
        ads_status_t rc = sink->emit_chunk_v2(sink->sink_ctx, (const uint8_t*)txt, strlen(txt), 0, 1, "utf-8", 5, NULL);
        if (rc != ADS_OK) return rc;
        out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
        return ADS_OK;
    }
    if (name_eq(ctx, "overflow_page")) {
        ads_locator_segment_v1_2_t seg;
        memset(&seg, 0, sizeof(seg));
        seg.struct_size = ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE;
        seg.kind = ADS_LOCATOR_DOCUMENT_PAGE;
        seg.page_or_row = 5000000000ULL;
        return sink->push_locator_v2(sink->sink_ctx, &seg);
    }

    uint8_t buf[128];
    size_t got = 0;
    ads_status_t rc = source->read_at(source->source_ctx, 0, buf, sizeof(buf) - 1, &got);
    if (rc != ADS_OK) return rc;
    buf[got] = '\0';

    /* Push a 64-bit DbRecord locator */
    ads_locator_segment_v1_2_t seg;
    memset(&seg, 0, sizeof(seg));
    seg.struct_size = ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE;
    seg.kind = ADS_LOCATOR_DB_RECORD;
    seg.schema_utf8 = "main";
    seg.schema_len = 4;
    seg.primary_utf8 = "users";
    seg.primary_len = 5;
    seg.secondary_utf8 = "rg=12:row=5000000000";
    seg.secondary_len = 20;
    seg.column_utf8 = "email";
    seg.column_len = 5;
    rc = sink->push_locator_v2(sink->sink_ctx, &seg);
    if (rc != ADS_OK) return rc;

    /* Emit chunk v2 with Identity OffsetMap */
    ads_offset_map_v1_2_t omap;
    memset(&omap, 0, sizeof(omap));
    omap.struct_size = ADS_OFFSET_MAP_V1_2_STRUCT_SIZE;
    omap.kind = ADS_OFFSET_MAP_IDENTITY;
    omap.raw_start = 0;
    omap.raw_end = (uint64_t)got;
    omap.utf8_len = (uint64_t)got;
    rc = sink->emit_chunk_v2(sink->sink_ctx, buf, got, 0, 1, "utf-8", 5, &omap);
    if (rc != ADS_OK) return rc;

    /* Emit record batch v2 */
    ads_record_field_v1_2_t field;
    memset(&field, 0, sizeof(field));
    field.struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
    field.name_utf8 = "module_dir";
    field.name_len = 10;
    field.value_utf8 = st->module_dir;
    field.value_len = strlen(st->module_dir);
    field.locator_segments = &seg;
    field.locator_segment_count = 1;
    rc = sink->emit_record_batch_v2(sink->sink_ctx, &field, 1);
    if (rc != ADS_OK) return rc;

    /* Open child stream v2 */
    ads_locator_segment_v1_2_t child_loc;
    memset(&child_loc, 0, sizeof(child_loc));
    child_loc.struct_size = ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE;
    child_loc.kind = ADS_LOCATOR_ARCHIVE_ENTRY;
    child_loc.primary_utf8 = "inner/note.txt";
    child_loc.primary_len = 14;
    ads_child_stream_v1_t child;
    memset(&child, 0, sizeof(child));
    const char* child_data = "child-secret-payload";
    rc = sink->open_child_stream_v2(
        sink->sink_ctx,
        "inner/note.txt", 14,
        (uint64_t)strlen(child_data), 1,
        &child_loc,
        "text/plain", 10,
        &child
    );
    if (rc != ADS_OK) return rc;
    rc = child.write(child.child_ctx, (const uint8_t*)child_data, strlen(child_data));
    if (rc != ADS_OK) {
        child.abort(child.child_ctx);
        return rc;
    }
    rc = child.finish(child.child_ctx);
    if (rc != ADS_OK) return rc;

    /* Emit progress */
    rc = sink->emit_progress(sink->sink_ctx, (uint64_t)got, "rows", 4, 1, 1, 1);
    if (rc != ADS_OK) return rc;

    sink->pop_locator(sink->sink_ctx);

    out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
    out_outcome->estimated = 0;
    out_outcome->encoding_utf8 = "utf-8";
    out_outcome->encoding_len = 5;
    out_outcome->detected_format_utf8 = "altfmt";
    out_outcome->detected_format_len = 6;
    return ADS_OK;
}

static ads_status_t ext_resolve_locator_text(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_locator_segment_v1_2_t* segments,
    size_t segment_count,
    ads_mutable_slice_v1_t* out_json_buf
) {
    (void)state;
    (void)host;
    (void)source;
    if (segment_count > 0 && segments && segments[0].kind == ADS_LOCATOR_JSON_PATH
        && segments[0].primary_utf8 && segments[0].primary_len == 7
        && memcmp(segments[0].primary_utf8, "$.large", 7) == 0) {
        const size_t body_len = 80 * 1024;
        const char* prefix = "{\"text\":\"";
        const char* suffix = "\",\"format\":\"testfmt\"}";
        const size_t prefix_len = strlen(prefix);
        const size_t suffix_len = strlen(suffix);
        const size_t total = prefix_len + body_len + suffix_len;
        out_json_buf->len = total;
        if (out_json_buf->cap < total) return ADS_ERR_BUFFER_TOO_SMALL;
        memcpy(out_json_buf->ptr, prefix, prefix_len);
        memset(out_json_buf->ptr + prefix_len, 'A', body_len);
        memcpy(out_json_buf->ptr + prefix_len + body_len, suffix, suffix_len);
        return ADS_OK;
    }
    const char* json = "{\"text\":\"resolved-leaf\",\"format\":\"testfmt\",\"schema\":\"main\",\"table\":\"users\",\"row_locator\":\"rg=12:row=5000000000\",\"column_name\":\"email\"}";
    size_t n = strlen(json);
    out_json_buf->len = n;
    if (out_json_buf->cap < n) return ADS_ERR_BUFFER_TOO_SMALL;
    memcpy(out_json_buf->ptr, json, n);
    return ADS_OK;
}

static ads_status_t ext_resolve_archive_entry(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const char* entry_path_utf8,
    size_t entry_path_len,
    const ads_child_stream_v1_t* out_child_stream
) {
    (void)state;
    (void)host;
    (void)source;
    const char* prefix = "entry:";
    ads_status_t rc = out_child_stream->write(out_child_stream->child_ctx, (const uint8_t*)prefix, strlen(prefix));
    if (rc != ADS_OK) return rc;
    rc = out_child_stream->write(out_child_stream->child_ctx, (const uint8_t*)entry_path_utf8, entry_path_len);
    if (rc != ADS_OK) return rc;
    return out_child_stream->finish(out_child_stream->child_ctx);
}

static const ads_extractor_ops_v1_t EXT_OPS = {
    .struct_size = ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
    .probe = ext_probe,
    .extract_stream = ext_extract_v1,
    .get_capabilities = ext_get_caps,
    .extract_stream_v2 = ext_extract_v2,
    .resolve_locator_text = ext_resolve_locator_text,
    .resolve_archive_entry = ext_resolve_archive_entry,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_EXTRACTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_2;
    out_desc->id_utf8 = "test.extractor.v12";
    out_desc->version_utf8 = "1.2.0";
    out_desc->init = ext_init;
    out_desc->shutdown = ext_shutdown;
    out_desc->ops = &EXT_OPS;
    return ADS_OK;
}
"#;

const EXPORTER_C: &str = r#"
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    ads_export_sink_v1_t sink;
    int aborted;
} exp_session_t;

static ads_status_t exp_init(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t len, void** out_state) {
    (void)host; (void)cfg; (void)len;
    *out_state = NULL;
    return ADS_OK;
}

static void exp_shutdown(void* state) { (void)state; }

static ads_status_t exp_begin_v1(
    void* state, const uint8_t* meta, size_t meta_len, const ads_export_sink_v1_t* sink, void** out_ctx
) {
    (void)state; (void)meta; (void)meta_len;
    exp_session_t* s = (exp_session_t*)calloc(1, sizeof(exp_session_t));
    if (!s) return ADS_ERR_RESOURCE_LIMIT;
    s->sink = *sink;
    *out_ctx = s;
    return ADS_OK;
}

static ads_status_t exp_begin_v2(
    void* state, const ads_host_api_v1_t* host, const uint8_t* meta, size_t meta_len,
    const ads_export_sink_v1_t* sink, void** out_ctx
) {
    (void)host;
    return exp_begin_v1(state, meta, meta_len, sink, out_ctx);
}

static ads_status_t exp_write_obj_v1(void* st, void* ctx, const ads_export_object_v1_t* obj) {
    (void)st; (void)ctx; (void)obj;
    return ADS_OK;
}

static ads_status_t exp_write_obj_v2(void* st, void* ctx, const ads_export_object_v1_2_t* obj) {
    (void)st;
    exp_session_t* s = (exp_session_t*)ctx;
    char line[256];
    int n = snprintf(line, sizeof(line), "OBJ:%llu:%u\n", (unsigned long long)obj->object_id, obj->status);
    return s->sink.write(s->sink.sink_ctx, (const uint8_t*)line, (size_t)n);
}

static ads_status_t exp_write_finding_v1(void* st, void* ctx, const ads_export_finding_v1_t* f) {
    (void)st; (void)ctx; (void)f;
    return ADS_OK;
}

static ads_status_t exp_write_finding_v2(void* st, void* ctx, const ads_export_finding_v1_2_t* f) {
    (void)st;
    exp_session_t* s = (exp_session_t*)ctx;
    char line[256];
    int n = snprintf(
        line, sizeof(line), "FIND:%.*s:%.*s\n",
        (int)f->detector_key_len, f->detector_key_utf8 ? f->detector_key_utf8 : "",
        (int)f->value_hmac_len, f->value_hmac_utf8 ? f->value_hmac_utf8 : ""
    );
    return s->sink.write(s->sink.sink_ctx, (const uint8_t*)line, (size_t)n);
}

static ads_status_t exp_write_distinct_v1(void* st, void* ctx, const ads_export_distinct_v1_t* d) {
    (void)st; (void)ctx; (void)d;
    return ADS_OK;
}

static ads_status_t exp_write_distinct_v2(void* st, void* ctx, const ads_export_distinct_v1_2_t* d) {
    (void)st;
    exp_session_t* s = (exp_session_t*)ctx;
    char line[256];
    int n = snprintf(
        line, sizeof(line), "DIST:%llu:%.*s\n",
        (unsigned long long)d->total_count,
        (int)d->value_hmac_len, d->value_hmac_utf8 ? d->value_hmac_utf8 : ""
    );
    return s->sink.write(s->sink.sink_ctx, (const uint8_t*)line, (size_t)n);
}

static ads_status_t exp_finish(void* st, void* ctx) {
    (void)st;
    exp_session_t* s = (exp_session_t*)ctx;
    const char* tail = "DONE\n";
    ads_status_t rc = s->sink.write(s->sink.sink_ctx, (const uint8_t*)tail, strlen(tail));
    if (rc == ADS_OK && s->sink.flush) rc = s->sink.flush(s->sink.sink_ctx);
    free(s);
    return rc;
}

static void exp_abort(void* st, void* ctx) {
    (void)st;
    exp_session_t* s = (exp_session_t*)ctx;
    if (!s) return;
    const char* msg = "ABORTED\n";
    if (s->sink.write) {
        (void)s->sink.write(s->sink.sink_ctx, (const uint8_t*)msg, strlen(msg));
    }
    free(s);
}

static const ads_exporter_ops_v1_t EXP_OPS = {
    .struct_size = ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE,
    .supports_streaming = 1,
    .format_id_utf8 = "testfmt-exp",
    .begin_export = exp_begin_v1,
    .write_object = exp_write_obj_v1,
    .write_finding = exp_write_finding_v1,
    .write_distinct = exp_write_distinct_v1,
    .finish_export = exp_finish,
    .begin_export_v2 = exp_begin_v2,
    .write_object_v2 = exp_write_obj_v2,
    .write_finding_v2 = exp_write_finding_v2,
    .write_distinct_v2 = exp_write_distinct_v2,
    .abort_export = exp_abort,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_EXPORTER;
    out_desc->flags = ADS_ABI_MINOR_V1_2;
    out_desc->id_utf8 = "test.exporter.v12";
    out_desc->version_utf8 = "1.2.0";
    out_desc->init = exp_init;
    out_desc->shutdown = exp_shutdown;
    out_desc->ops = &EXP_OPS;
    return ADS_OK;
}
"#;

const VALIDATOR_C: &str = r#"
#include "ads_plugin.h"
#include <string.h>

static ads_status_t val_validate(
    void* state,
    const char* key_utf8,
    size_t key_len,
    const ads_slice_t* items,
    size_t count,
    uint8_t* out_verdicts
) {
    (void)state; (void)key_utf8; (void)key_len;
    for (size_t i = 0; i < count; ++i) {
        if (items[i].len == 11 && memcmp(items[i].ptr, "BAD_VERDICT", 11) == 0) {
            out_verdicts[i] = 99;
        } else if (items[i].len >= 3 && memcmp(items[i].ptr, "OK:", 3) == 0) {
            out_verdicts[i] = ADS_VERDICT_PASS;
        } else {
            out_verdicts[i] = ADS_VERDICT_FAIL;
        }
    }
    return ADS_OK;
}

static const ads_validator_ops_v1_t VAL_OPS = {
    .struct_size = ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
    .validate_batch = val_validate,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "test.validator";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = NULL;
    out_desc->shutdown = NULL;
    out_desc->ops = &VAL_OPS;
    return ADS_OK;
}
"#;

const ANALYZER_C: &str = r#"
#include "ads_plugin.h"
#include <stdlib.h>
#include <string.h>

static ads_status_t ana_analyze(
    void* state,
    const ads_chunk_input_v1_t* chunks,
    size_t chunk_count,
    ads_span_finding_v1_t** out_findings,
    size_t* out_count
) {
    (void)state;
    ads_span_finding_v1_t* arr = (ads_span_finding_v1_t*)calloc(chunk_count ? chunk_count : 1, sizeof(ads_span_finding_v1_t));
    size_t found = 0;
    for (size_t i = 0; i < chunk_count; ++i) {
        const uint8_t* data = chunks[i].data.ptr;
        size_t len = chunks[i].data.len;
        if (len >= 6 && memcmp(data, "SECRET", 6) == 0) {
            arr[found].chunk_id = chunks[i].chunk_id;
            arr[found].detector_key_utf8 = "custom.secret";
            arr[found].detector_key_len = 13;
            arr[found].start = 0;
            arr[found].end = 6;
            arr[found].confidence_bp = 9200;
            arr[found].has_external_llr = 1;
            arr[found].signal_flags = 0;
            arr[found].external_llr = 2.5;
            found++;
        } else if (len >= 6 && memcmp(data, "BOOST!", 6) == 0) {
            arr[found].chunk_id = chunks[i].chunk_id;
            arr[found].detector_key_utf8 = "ru.address";
            arr[found].detector_key_len = 10;
            arr[found].start = 0;
            arr[found].end = 6;
            arr[found].confidence_bp = 8500;
            arr[found].has_external_llr = 1;
            arr[found].signal_flags = ADS_SPAN_SIGNAL_BOOST_ONLY;
            arr[found].external_llr = 1.75;
            found++;
        } else if (len >= 6 && memcmp(data, "UNKBIT", 6) == 0) {
            arr[found].chunk_id = chunks[i].chunk_id;
            arr[found].detector_key_utf8 = "ru.full_name";
            arr[found].detector_key_len = 12;
            arr[found].start = 0;
            arr[found].end = 6;
            arr[found].confidence_bp = 8000;
            arr[found].has_external_llr = 1;
            arr[found].signal_flags = (uint8_t)(1u << 7);
            arr[found].external_llr = 1.25;
            found++;
        } else if (len >= 6 && memcmp(data, "BOSTUK", 6) == 0) {
            arr[found].chunk_id = chunks[i].chunk_id;
            arr[found].detector_key_utf8 = "ru.address";
            arr[found].detector_key_len = 10;
            arr[found].start = 0;
            arr[found].end = 6;
            arr[found].confidence_bp = 8100;
            arr[found].has_external_llr = 1;
            arr[found].signal_flags = (uint8_t)(ADS_SPAN_SIGNAL_BOOST_ONLY | (1u << 7));
            arr[found].external_llr = 1.5;
            found++;
        } else if (len >= 6 && memcmp(data, "BADRES", 6) == 0) {
            arr[found].chunk_id = chunks[i].chunk_id;
            arr[found].detector_key_utf8 = "ru.full_name";
            arr[found].detector_key_len = 12;
            arr[found].start = 0;
            arr[found].end = 6;
            arr[found].confidence_bp = 8000;
            arr[found].has_external_llr = 1;
            arr[found].signal_flags = 0;
            arr[found].reserved[2] = 0x42;
            arr[found].external_llr = 1.0;
            found++;
        }
    }
    *out_findings = arr;
    *out_count = found;
    return ADS_OK;
}

static void ana_free(void* state, ads_span_finding_v1_t* findings, size_t count) {
    (void)state; (void)count;
    free(findings);
}

static ads_status_t ana_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    (void)host;
    *out_state = NULL;
    if (cfg_json != NULL && cfg_len >= 9) {
        for (size_t i = 0; i + 9 <= cfg_len; ++i) {
            if (memcmp(cfg_json + i, "FAIL_INIT", 9) == 0) {
                return ADS_ERR_INVALID_ARGUMENT;
            }
        }
    }
    return ADS_OK;
}

static void ana_shutdown(void* state) {
    (void)state;
}

static const ads_analyzer_ops_v1_t ANA_OPS = {
    .struct_size = ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
    .analyze_batch = ana_analyze,
    .free_findings = ana_free,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ANALYZER;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "test.analyzer";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = ana_init;
    out_desc->shutdown = ana_shutdown;
    out_desc->ops = &ANA_OPS;
    return ADS_OK;
}
"#;
