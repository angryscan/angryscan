use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

#[allow(clippy::struct_field_names)]
struct CompiledFixtures {
    extractor_so: PathBuf,
    exporter_so: PathBuf,
    validator_so: PathBuf,
    analyzer_so: PathBuf,
    engine_v1_1_so: PathBuf,
    engine_v1_3_null_probe_so: PathBuf,
    engine_v1_3_null_info_so: PathBuf,
    engine_v1_3_so: PathBuf,
    connector_v1_1_so: PathBuf,
    connector_v1_4_missing_req_so: PathBuf,
    connector_v1_4_bad_caps_so: PathBuf,
    connector_v1_4_full_so: PathBuf,
    connector_v1_5_full_so: PathBuf,
}

static FIXTURES: OnceLock<CompiledFixtures> = OnceLock::new();
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| repo_root().join("target"), PathBuf::from)
}

fn fixtures_cache_dir() -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"\0");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");

    if let Ok(out) = Command::new("cc").arg("--version").output() {
        hasher.update(&out.stdout);
        hasher.update(b"\0");
        hasher.update(&out.stderr);
        hasher.update(b"\0");
    }

    let header_path = repo_root().join("spec").join("c").join("ads_plugin.h");
    let header_bytes = std::fs::read(&header_path).expect("read spec/c/ads_plugin.h");
    hasher.update(&header_bytes);
    hasher.update(b"\0");

    for src in [
        EXTRACTOR_C,
        EXPORTER_C,
        VALIDATOR_C,
        ANALYZER_C,
        ENGINE_V1_1_C,
        ENGINE_V1_3_NULL_PROBE_C,
        ENGINE_V1_3_NULL_INFO_C,
        ENGINE_V1_3_C,
        CONNECTOR_V1_1_C,
        CONNECTOR_V1_4_MISSING_REQ_C,
        CONNECTOR_V1_4_BAD_CAPS_C,
        CONNECTOR_V1_4_FULL_C,
    ] {
        hasher.update((src.len() as u64).to_le_bytes());
        hasher.update(src.as_bytes());
    }

    let digest = hasher.finalize();
    let hash_hex = hex::encode(&digest[..16]);
    target_dir()
        .join("tmp")
        .join("ads-c-fixtures")
        .join(hash_hex)
}

fn compile_c_cdylib(cache_dir: &Path, name: &str, source: &str) -> PathBuf {
    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else if cfg!(windows) {
        "dll"
    } else {
        "so"
    };
    let out_path = cache_dir.join(format!("lib{name}.{ext}"));
    if out_path.is_file() {
        return out_path;
    }

    std::fs::create_dir_all(cache_dir).expect("create c fixtures cache dir");

    let unique = format!(
        "{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let src_path = cache_dir.join(format!("{name}.{unique}.c"));
    let tmp_out = cache_dir.join(format!("{name}.{unique}.tmp.{ext}"));
    std::fs::write(&src_path, source).expect("write c fixture");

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
        .arg(&tmp_out);

    let output = cmd.output().expect("invoke cc to compile C test plugin");
    let _ = std::fs::remove_file(&src_path);
    if !output.status.success() {
        let _ = std::fs::remove_file(&tmp_out);
        panic!(
            "cc failed for {name}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    match std::fs::rename(&tmp_out, &out_path) {
        Ok(()) => {}
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_out);
            // Concurrent nextest processes may publish the same fixture first
            // (notably on Windows where `rename` fails with `AlreadyExists`).
            assert!(
                out_path.is_file(),
                "failed to publish compiled C fixture {name} to {}: {err}",
                out_path.display()
            );
        }
    }
    out_path
}

fn fixtures() -> &'static CompiledFixtures {
    FIXTURES.get_or_init(|| {
        let dir = fixtures_cache_dir();
        let extractor_so = compile_c_cdylib(&dir, "test_extractor_v1_2", EXTRACTOR_C);
        let exporter_so = compile_c_cdylib(&dir, "test_exporter_v1_2", EXPORTER_C);
        let validator_so = compile_c_cdylib(&dir, "test_validator_v1_1", VALIDATOR_C);
        let analyzer_so = compile_c_cdylib(&dir, "test_analyzer_v1_1", ANALYZER_C);
        let engine_v1_1_so = compile_c_cdylib(&dir, "test_engine_v1_1", ENGINE_V1_1_C);
        let engine_v1_3_null_probe_so = compile_c_cdylib(
            &dir,
            "test_engine_v1_3_null_probe",
            ENGINE_V1_3_NULL_PROBE_C,
        );
        let engine_v1_3_null_info_so =
            compile_c_cdylib(&dir, "test_engine_v1_3_null_info", ENGINE_V1_3_NULL_INFO_C);
        let engine_v1_3_so = compile_c_cdylib(&dir, "test_engine_v1_3", ENGINE_V1_3_C);
        let connector_v1_1_so = compile_c_cdylib(&dir, "test_connector_v1_1", CONNECTOR_V1_1_C);
        let connector_v1_4_missing_req_so = compile_c_cdylib(
            &dir,
            "test_connector_v1_4_missing_req",
            CONNECTOR_V1_4_MISSING_REQ_C,
        );
        let connector_v1_4_bad_caps_so = compile_c_cdylib(
            &dir,
            "test_connector_v1_4_bad_caps",
            CONNECTOR_V1_4_BAD_CAPS_C,
        );
        let connector_v1_4_full_so =
            compile_c_cdylib(&dir, "test_connector_v1_4_full", CONNECTOR_V1_4_FULL_C);
        let connector_v1_5_full_so =
            compile_c_cdylib(&dir, "test_connector_v1_5_full", CONNECTOR_V1_5_FULL_C);
        CompiledFixtures {
            extractor_so,
            exporter_so,
            validator_so,
            analyzer_so,
            engine_v1_1_so,
            engine_v1_3_null_probe_so,
            engine_v1_3_null_info_so,
            engine_v1_3_so,
            connector_v1_1_so,
            connector_v1_4_missing_req_so,
            connector_v1_4_bad_caps_so,
            connector_v1_4_full_so,
            connector_v1_5_full_so,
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

pub fn engine_v1_1_cdylib_path() -> &'static Path {
    &fixtures().engine_v1_1_so
}

pub fn engine_v1_3_null_probe_cdylib_path() -> &'static Path {
    &fixtures().engine_v1_3_null_probe_so
}

pub fn connector_v1_1_cdylib_path() -> &'static Path {
    &fixtures().connector_v1_1_so
}

pub fn connector_v1_4_missing_req_cdylib_path() -> &'static Path {
    &fixtures().connector_v1_4_missing_req_so
}

pub fn connector_v1_4_bad_caps_cdylib_path() -> &'static Path {
    &fixtures().connector_v1_4_bad_caps_so
}

pub fn connector_v1_4_full_cdylib_path() -> &'static Path {
    &fixtures().connector_v1_4_full_so
}

pub fn connector_v1_5_full_cdylib_path() -> &'static Path {
    &fixtures().connector_v1_5_full_so
}

pub fn engine_v1_3_null_info_cdylib_path() -> &'static Path {
    &fixtures().engine_v1_3_null_info_so
}

pub fn engine_v1_3_cdylib_path() -> &'static Path {
    &fixtures().engine_v1_3_so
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

static long parse_json_long_field(const uint8_t* cfg, size_t cfg_len, const char* key) {
    if (!cfg || cfg_len == 0 || cfg_len >= 900) return 0;
    char buf[1024];
    memcpy(buf, cfg, cfg_len);
    buf[cfg_len] = '\0';
    const char* p = strstr(buf, key);
    if (!p) return 0;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    return strtol(p, NULL, 10);
}

static ads_status_t ext_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    extractor_state_t* st = (extractor_state_t*)calloc(1, sizeof(extractor_state_t));
    if (!st) return ADS_ERR_RESOURCE_LIMIT;

    long init_fail = parse_json_long_field(cfg_json, cfg_len, "\"init_fail\"");
    if (init_fail != 0) {
        free(st);
        return ADS_ERR_INVALID_ARGUMENT;
    }

    long init_sleep = parse_json_long_field(cfg_json, cfg_len, "\"init_sleep_ms\"");
    if (init_sleep > 0) {
        sleep_ms(init_sleep);
    }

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
    if (ctx && ctx->extension_utf8 && ctx->extension_len == 14 &&
        memcmp(ctx->extension_utf8, "ocr_flag_probe", 14) == 0) {
        const char* txt = (ctx->flags & ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE)
            ? "ocr_flag=1"
            : "ocr_flag=0";
        ads_status_t rc = sink->emit_chunk_v2(
            sink->sink_ctx,
            (const uint8_t*)txt,
            strlen(txt),
            0,
            1,
            "utf-8",
            5,
            NULL);
        if (rc != ADS_OK) return rc;
        out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
        return ADS_OK;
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
    if (name_eq(ctx, "slow_ocr_400ms")) {
        sleep_ms(400);
        const char* txt = "ocr-slow-ok";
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
    if (name_eq(ctx, "perf14_barriers")) {
        ads_record_field_v1_2_t f;
        memset(&f, 0, sizeof(f));
        f.struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
        f.name_utf8 = "col";
        f.name_len = 3;

        /* Row 0 before push_locator */
        f.value_utf8 = "row0_root";
        f.value_len = 9;
        ads_status_t rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
        if (rc != ADS_OK) return rc;

        ads_locator_segment_v1_2_t page_seg;
        memset(&page_seg, 0, sizeof(page_seg));
        page_seg.struct_size = ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE;
        page_seg.kind = ADS_LOCATOR_DOCUMENT_PAGE;
        page_seg.page_or_row = 7;
        rc = sink->push_locator_v2(sink->sink_ctx, &page_seg);
        if (rc != ADS_OK) return rc;

        /* Rows 1..=2 inside page 7 before pop_locator */
        f.value_utf8 = "row1_p7";
        f.value_len = 7;
        rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
        if (rc != ADS_OK) return rc;
        f.value_utf8 = "row2_p7";
        f.value_len = 7;
        rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
        if (rc != ADS_OK) return rc;

        sink->pop_locator(sink->sink_ctx);

        /* Row 3 before emit_chunk */
        f.value_utf8 = "row3_before_chunk";
        f.value_len = 17;
        rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
        if (rc != ADS_OK) return rc;

        const char* mid = "MID_CHUNK";
        rc = sink->emit_chunk_v2(sink->sink_ctx, (const uint8_t*)mid, strlen(mid), 0, 1, "utf-8", 5, NULL);
        if (rc != ADS_OK) return rc;

        /* Row 4 before open_child_stream + Row 5 before emit_progress + Row 6 before completion */
        f.value_utf8 = "row4_before_child";
        f.value_len = 17;
        rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
        if (rc != ADS_OK) return rc;

        ads_child_stream_v1_t child;
        memset(&child, 0, sizeof(child));
        rc = sink->open_child_stream_v2(sink->sink_ctx, "c.txt", 5, 2, 1, NULL, "text/plain", 10, &child);
        if (rc != ADS_OK) return rc;
        rc = child.write(child.child_ctx, (const uint8_t*)"hi", 2);
        if (rc != ADS_OK) { child.abort(child.child_ctx); return rc; }
        rc = child.finish(child.child_ctx);
        if (rc != ADS_OK) return rc;

        f.value_utf8 = "row5_before_prog";
        f.value_len = 16;
        rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
        if (rc != ADS_OK) return rc;

        rc = sink->emit_progress(sink->sink_ctx, 16, "rows", 4, 5, 1, 6);
        if (rc != ADS_OK) return rc;

        f.value_utf8 = "row6_tail";
        f.value_len = 9;
        rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
        if (rc != ADS_OK) return rc;

        out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
        return ADS_OK;
    }
    if (name_eq(ctx, "perf14_escalate")) {
        ads_record_field_v1_2_t f;
        memset(&f, 0, sizeof(f));
        f.struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
        f.name_utf8 = "col";
        f.name_len = 3;
        f.value_utf8 = "before_escalate";
        f.value_len = 15;
        for (int i = 0; i < 5; ++i) {
            ads_status_t rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
            if (rc != ADS_OK) return rc;
        }
        if (sink->escalate) {
            ads_status_t rc = sink->escalate(sink->sink_ctx, ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY, "need_ocr", 8);
            if (rc != ADS_OK) return rc;
        }
        out_outcome->kind = ADS_EXTRACT_OUTCOME_ESCALATE;
        out_outcome->escalate_reason_code = ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY;
        out_outcome->detail_utf8 = "need_ocr";
        out_outcome->detail_len = 8;
        return ADS_OK;
    }
    if (name_eq(ctx, "perf14_skip")) {
        ads_record_field_v1_2_t f;
        memset(&f, 0, sizeof(f));
        f.struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
        f.name_utf8 = "col";
        f.name_len = 3;
        f.value_utf8 = "before_skip";
        f.value_len = 11;
        for (int i = 0; i < 3; ++i) {
            ads_status_t rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
            if (rc != ADS_OK) return rc;
        }
        if (sink->skip) {
            ads_status_t rc = sink->skip(sink->sink_ctx, ADS_SKIP_REASON_ENCRYPTED);
            if (rc != ADS_OK) return rc;
        }
        out_outcome->kind = ADS_EXTRACT_OUTCOME_SKIPPED;
        out_outcome->skip_reason_code = ADS_SKIP_REASON_ENCRYPTED;
        return ADS_OK;
    }
    if (name_eq(ctx, "perf14_many_rows")) {
        char val_buf[256];
        memset(val_buf, 'R', sizeof(val_buf));
        ads_record_field_v1_2_t f;
        memset(&f, 0, sizeof(f));
        f.struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
        f.name_utf8 = "payload_col";
        f.name_len = 11;
        for (int row = 0; row < 200; ++row) {
            int prefix = snprintf(val_buf, 32, "row=%03d:", row);
            val_buf[prefix] = 'R';
            f.value_utf8 = val_buf;
            f.value_len = 200;
            ads_status_t rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
            if (rc != ADS_OK) return rc;
        }
        out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
        return ADS_OK;
    }
    if (name_eq(ctx, "perf14_cancel_buffered")) {
        /* Emit 10 rows (< 128 batch threshold, so still buffered in RpcSinkProxy),
           then wait until host triggers cancellation and exit cooperatively without flushing! */
        ads_record_field_v1_2_t f;
        memset(&f, 0, sizeof(f));
        f.struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
        f.name_utf8 = "secret_col";
        f.name_len = 10;
        f.value_utf8 = "UNFLUSHED_SECRET_ROW";
        f.value_len = 20;
        for (int i = 0; i < 10; ++i) {
            ads_status_t rc = sink->emit_record_batch_v2(sink->sink_ctx, &f, 1);
            if (rc != ADS_OK) return rc;
        }
        for (int i = 0; i < 200; ++i) {
            if (sink->check_cancelled && sink->check_cancelled(sink->sink_ctx)) {
                out_outcome->kind = ADS_EXTRACT_OUTCOME_SKIPPED;
                return ADS_OK;
            }
            sleep_ms(10);
        }
        return ADS_ERR_RESOURCE_LIMIT;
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
        && segments[0].primary_utf8 && segments[0].primary_len > 8
        && memcmp(segments[0].primary_utf8, "$.sleep:", 8) == 0) {
        char num_buf[32];
        size_t num_len = segments[0].primary_len - 8;
        if (num_len >= sizeof(num_buf)) num_len = sizeof(num_buf) - 1;
        memcpy(num_buf, segments[0].primary_utf8 + 8, num_len);
        num_buf[num_len] = '\0';
        long ms = strtol(num_buf, NULL, 10);
        if (ms > 0) {
            sleep_ms(ms);
        }
    }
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

const ENGINE_V1_1_C: &str = r#"
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_init_marker(const uint8_t* cfg, size_t cfg_len) {
    if (!cfg || cfg_len == 0 || cfg_len >= 900) return;
    char buf[1024];
    memcpy(buf, cfg, cfg_len);
    buf[cfg_len] = '\0';
    const char* key = "\"init_marker\":\"";
    const char* p = strstr(buf, key);
    if (!p) return;
    p += strlen(key);
    const char* end = strchr(p, '"');
    if (!end) return;
    char path[1024];
    size_t n = (size_t)(end - p);
    if (n >= sizeof(path)) n = sizeof(path) - 1;
    memcpy(path, p, n);
    path[n] = '\0';
    FILE* f = fopen(path, "wb");
    if (f) {
        fprintf(f, "INIT_CALLED");
        fclose(f);
    }
}

static ads_status_t eng_init(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t len, void** out_state) {
    (void)host;
    write_init_marker(cfg, len);
    *out_state = NULL;
    return ADS_OK;
}
static void eng_shutdown(void* st) { (void)st; }
static ads_status_t eng_compile(void* st, const ads_host_api_v1_t* h, const uint8_t* j, size_t l, void** o) {
    (void)st; (void)h; (void)j; (void)l; *o = (void*)1; return ADS_OK;
}
static void eng_destroy_prog(void* st, void* p) { (void)st; (void)p; }
static ads_status_t eng_new_scratch(void* st, const void* p, void** o) {
    (void)st; (void)p; *o = (void*)1; return ADS_OK;
}
static void eng_destroy_scratch(void* st, void* s) { (void)st; (void)s; }
static ads_status_t eng_scan(void* st, const void* p, void* s, const uint8_t* d, size_t l, ads_engine_match_v1_t* o, size_t c, size_t* n) {
    (void)st; (void)p; (void)s; (void)d; (void)l; (void)o; (void)c; *n = 0; return ADS_OK;
}

static const ads_engine_ops_v1_t ENG_OPS = {
    .struct_size = ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE,
    .compile_rules = eng_compile,
    .destroy_program = eng_destroy_prog,
    .new_scratch = eng_new_scratch,
    .destroy_scratch = eng_destroy_scratch,
    .scan_window = eng_scan,
    .probe_platform = NULL,
    .get_program_info = NULL,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ENGINE;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "test.engine.v11";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = eng_init;
    out_desc->shutdown = eng_shutdown;
    out_desc->ops = &ENG_OPS;
    return ADS_OK;
}
"#;

const ENGINE_V1_3_NULL_PROBE_C: &str = r#"
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_init_marker(const uint8_t* cfg, size_t cfg_len) {
    if (!cfg || cfg_len == 0 || cfg_len >= 900) return;
    char buf[1024];
    memcpy(buf, cfg, cfg_len);
    buf[cfg_len] = '\0';
    const char* key = "\"init_marker\":\"";
    const char* p = strstr(buf, key);
    if (!p) return;
    p += strlen(key);
    const char* end = strchr(p, '"');
    if (!end) return;
    char path[1024];
    size_t n = (size_t)(end - p);
    if (n >= sizeof(path)) n = sizeof(path) - 1;
    memcpy(path, p, n);
    path[n] = '\0';
    FILE* f = fopen(path, "wb");
    if (f) {
        fprintf(f, "INIT_CALLED");
        fclose(f);
    }
}

static ads_status_t eng_init(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t len, void** out_state) {
    (void)host;
    write_init_marker(cfg, len);
    *out_state = NULL;
    return ADS_OK;
}
static void eng_shutdown(void* st) { (void)st; }
static ads_status_t eng_compile(void* st, const ads_host_api_v1_t* h, const uint8_t* j, size_t l, void** o) {
    (void)st; (void)h; (void)j; (void)l; *o = (void*)1; return ADS_OK;
}
static void eng_destroy_prog(void* st, void* p) { (void)st; (void)p; }
static ads_status_t eng_new_scratch(void* st, const void* p, void** o) {
    (void)st; (void)p; *o = (void*)1; return ADS_OK;
}
static void eng_destroy_scratch(void* st, void* s) { (void)st; (void)s; }
static ads_status_t eng_scan(void* st, const void* p, void* s, const uint8_t* d, size_t l, ads_engine_match_v1_t* o, size_t c, size_t* n) {
    (void)st; (void)p; (void)s; (void)d; (void)l; (void)o; (void)c; *n = 0; return ADS_OK;
}
static ads_status_t eng_info(void* st, const void* p, ads_engine_program_info_v1_t* i, uint8_t* s, size_t c, size_t* n) {
    (void)st; (void)p; (void)i; (void)s; (void)c; *n = 0; return ADS_OK;
}

static const ads_engine_ops_v1_t ENG_OPS = {
    .struct_size = ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    .compile_rules = eng_compile,
    .destroy_program = eng_destroy_prog,
    .new_scratch = eng_new_scratch,
    .destroy_scratch = eng_destroy_scratch,
    .scan_window = eng_scan,
    .probe_platform = NULL,
    .get_program_info = eng_info,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ENGINE;
    out_desc->flags = ADS_ABI_MINOR_V1_3;
    out_desc->id_utf8 = "test.engine.null_probe";
    out_desc->version_utf8 = "1.3.0";
    out_desc->init = eng_init;
    out_desc->shutdown = eng_shutdown;
    out_desc->ops = &ENG_OPS;
    return ADS_OK;
}
"#;

const ENGINE_V1_3_NULL_INFO_C: &str = r#"
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_init_marker(const uint8_t* cfg, size_t cfg_len) {
    if (!cfg || cfg_len == 0 || cfg_len >= 900) return;
    char buf[1024];
    memcpy(buf, cfg, cfg_len);
    buf[cfg_len] = '\0';
    const char* key = "\"init_marker\":\"";
    const char* p = strstr(buf, key);
    if (!p) return;
    p += strlen(key);
    const char* end = strchr(p, '"');
    if (!end) return;
    char path[1024];
    size_t n = (size_t)(end - p);
    if (n >= sizeof(path)) n = sizeof(path) - 1;
    memcpy(path, p, n);
    path[n] = '\0';
    FILE* f = fopen(path, "wb");
    if (f) {
        fprintf(f, "INIT_CALLED");
        fclose(f);
    }
}

static ads_status_t eng_init(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t len, void** out_state) {
    (void)host;
    write_init_marker(cfg, len);
    *out_state = NULL;
    return ADS_OK;
}
static void eng_shutdown(void* st) { (void)st; }
static ads_status_t eng_compile(void* st, const ads_host_api_v1_t* h, const uint8_t* j, size_t l, void** o) {
    (void)st; (void)h; (void)j; (void)l; *o = (void*)1; return ADS_OK;
}
static void eng_destroy_prog(void* st, void* p) { (void)st; (void)p; }
static ads_status_t eng_new_scratch(void* st, const void* p, void** o) {
    (void)st; (void)p; *o = (void*)1; return ADS_OK;
}
static void eng_destroy_scratch(void* st, void* s) { (void)st; (void)s; }
static ads_status_t eng_scan(void* st, const void* p, void* s, const uint8_t* d, size_t l, ads_engine_match_v1_t* o, size_t c, size_t* n) {
    (void)st; (void)p; (void)s; (void)d; (void)l; (void)o; (void)c; *n = 0; return ADS_OK;
}
static ads_status_t eng_probe(void* st) { (void)st; return ADS_OK; }

static const ads_engine_ops_v1_t ENG_OPS = {
    .struct_size = ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    .compile_rules = eng_compile,
    .destroy_program = eng_destroy_prog,
    .new_scratch = eng_new_scratch,
    .destroy_scratch = eng_destroy_scratch,
    .scan_window = eng_scan,
    .probe_platform = eng_probe,
    .get_program_info = NULL,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ENGINE;
    out_desc->flags = ADS_ABI_MINOR_V1_3;
    out_desc->id_utf8 = "test.engine.null_info";
    out_desc->version_utf8 = "1.3.0";
    out_desc->init = eng_init;
    out_desc->shutdown = eng_shutdown;
    out_desc->ops = &ENG_OPS;
    return ADS_OK;
}
"#;

const ENGINE_V1_3_C: &str = r#"
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char lifecycle_log[1024];
    char dump_rules_json[1024];
    char scenario[64];
    char rule_statuses[128];
    int probe_unsupported;
    int compile_unsupported;
    int program_info_unsupported;
    int huge_rule_status_count;
    uint64_t database_bytes;
    uint64_t scratch_bytes;
} engine_state_t;

typedef struct {
    size_t rule_count;
    uint8_t statuses[128];
    uint32_t som_count;
    uint32_t end_only_count;
    uint32_t rejected_count;
} engine_prog_t;

typedef struct {
    int dummy;
} engine_scratch_t;

static void append_log(const engine_state_t* st, const char* line) {
    if (!st || st->lifecycle_log[0] == '\0') return;
    FILE* f = fopen(st->lifecycle_log, "ab");
    if (f) {
        fprintf(f, "%s\n", line);
        fclose(f);
    }
}

static void parse_json_str(const char* buf, const char* key, char* out, size_t out_cap) {
    out[0] = '\0';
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

static uint64_t parse_json_u64(const char* buf, const char* key, uint64_t def_val) {
    const char* p = strstr(buf, key);
    if (!p) return def_val;
    p += strlen(key);
    return (uint64_t)strtoull(p, NULL, 10);
}

static int parse_json_bool(const char* buf, const char* key) {
    const char* p = strstr(buf, key);
    if (!p) return 0;
    p += strlen(key);
    return strncmp(p, "true", 4) == 0 ? 1 : 0;
}

static size_t count_rules_in_json(const uint8_t* json, size_t len) {
    size_t count = 0;
    const char* needle = "\"rule_index\"";
    size_t nlen = strlen(needle);
    for (size_t i = 0; i + nlen <= len; ++i) {
        if (memcmp(json + i, needle, nlen) == 0) {
            count++;
        }
    }
    return count;
}

static ads_status_t eng_init(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t len, void** out_state) {
    (void)host;
    engine_state_t* st = (engine_state_t*)calloc(1, sizeof(engine_state_t));
    if (!st) return ADS_ERR_RESOURCE_LIMIT;
    st->database_bytes = 4096;
    st->scratch_bytes = 1024;
    if (cfg && len > 0) {
        size_t copy_len = len < 4095 ? len : 4095;
        char buf[4096];
        memcpy(buf, cfg, copy_len);
        buf[copy_len] = '\0';
        parse_json_str(buf, "\"lifecycle_log\":\"", st->lifecycle_log, sizeof(st->lifecycle_log));
        parse_json_str(buf, "\"dump_rules_json\":\"", st->dump_rules_json, sizeof(st->dump_rules_json));
        parse_json_str(buf, "\"scenario\":\"", st->scenario, sizeof(st->scenario));
        parse_json_str(buf, "\"rule_statuses\":\"", st->rule_statuses, sizeof(st->rule_statuses));
        st->probe_unsupported = parse_json_bool(buf, "\"probe_unsupported\":");
        st->compile_unsupported = parse_json_bool(buf, "\"compile_unsupported\":");
        st->program_info_unsupported = parse_json_bool(buf, "\"program_info_unsupported\":");
        st->huge_rule_status_count = parse_json_bool(buf, "\"huge_rule_status_count\":");
        st->database_bytes = parse_json_u64(buf, "\"database_bytes\":", 4096);
        st->scratch_bytes = parse_json_u64(buf, "\"scratch_bytes\":", 1024);
    }
    append_log(st, "init");
    *out_state = st;
    return ADS_OK;
}

static void eng_shutdown(void* state) {
    engine_state_t* st = (engine_state_t*)state;
    if (!st) return;
    append_log(st, "shutdown");
    free(st);
}

static ads_status_t eng_probe_platform(void* state) {
    engine_state_t* st = (engine_state_t*)state;
    if (st && st->probe_unsupported) {
        return ADS_ERR_UNSUPPORTED;
    }
    return ADS_OK;
}

static ads_status_t eng_compile_rules(
    void* state,
    const ads_host_api_v1_t* host,
    const uint8_t* rules_json,
    size_t rules_len,
    void** out_prog
) {
    (void)host;
    engine_state_t* st = (engine_state_t*)state;
    if (!st || !out_prog) return ADS_ERR_INVALID_ARGUMENT;
    append_log(st, "compile");

    if (st->compile_unsupported) {
        return ADS_ERR_UNSUPPORTED;
    }

    if (st->dump_rules_json[0] != '\0' && rules_json && rules_len > 0) {
        FILE* f = fopen(st->dump_rules_json, "wb");
        if (f) {
            fwrite(rules_json, 1, rules_len, f);
            fclose(f);
        }
    }

    engine_prog_t* prog = (engine_prog_t*)calloc(1, sizeof(engine_prog_t));
    if (!prog) return ADS_ERR_RESOURCE_LIMIT;

    size_t n = count_rules_in_json(rules_json, rules_len);
    if (n > 128) n = 128;
    prog->rule_count = n;
    size_t cfg_status_len = strlen(st->rule_statuses);
    for (size_t i = 0; i < n; ++i) {
        uint8_t s = ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST;
        if (i < cfg_status_len) {
            char c = st->rule_statuses[i];
            if (c == '0') s = ADS_ENGINE_RULE_STATUS_REJECTED;
            else if (c == '1') s = ADS_ENGINE_RULE_STATUS_END_ONLY;
            else if (c == '2') s = ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST;
            else s = (uint8_t)(c - '0');
        }
        prog->statuses[i] = s;
        if (s == ADS_ENGINE_RULE_STATUS_REJECTED) prog->rejected_count++;
        else if (s == ADS_ENGINE_RULE_STATUS_END_ONLY) prog->end_only_count++;
        else if (s == ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST) prog->som_count++;
    }

    *out_prog = prog;
    return ADS_OK;
}

static void eng_destroy_program(void* state, void* prog) {
    engine_state_t* st = (engine_state_t*)state;
    append_log(st, "destroy_program");
    free(prog);
}

static ads_status_t eng_get_program_info(
    void* state,
    const void* prog_ptr,
    ads_engine_program_info_v1_t* out_info,
    uint8_t* out_rule_statuses,
    size_t rule_statuses_cap,
    size_t* out_rule_status_count
) {
    engine_state_t* st = (engine_state_t*)state;
    const engine_prog_t* prog = (const engine_prog_t*)prog_ptr;
    if (!st || !prog || !out_info || !out_rule_status_count) return ADS_ERR_INVALID_ARGUMENT;
    if (st->program_info_unsupported) {
        return ADS_ERR_UNSUPPORTED;
    }
    if (st->huge_rule_status_count) {
        *out_rule_status_count = 1000000;
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    *out_rule_status_count = prog->rule_count;
    if (rule_statuses_cap < prog->rule_count) {
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    out_info->struct_size = (uint32_t)sizeof(ads_engine_program_info_v1_t);
    out_info->compiled_rule_count = prog->som_count + prog->end_only_count;
    out_info->som_rule_count = prog->som_count;
    out_info->end_only_rule_count = prog->end_only_count;
    out_info->rejected_rule_count = prog->rejected_count;
    out_info->reserved = 0;
    out_info->database_bytes = st->database_bytes;
    out_info->scratch_bytes = st->scratch_bytes;
    if (prog->rule_count > 0 && out_rule_statuses) {
        memcpy(out_rule_statuses, prog->statuses, prog->rule_count);
    }
    return ADS_OK;
}

static ads_status_t eng_new_scratch(void* state, const void* prog, void** out_scratch) {
    (void)prog;
    engine_state_t* st = (engine_state_t*)state;
    append_log(st, "new_scratch");
    engine_scratch_t* sc = (engine_scratch_t*)calloc(1, sizeof(engine_scratch_t));
    if (!sc) return ADS_ERR_RESOURCE_LIMIT;
    *out_scratch = sc;
    return ADS_OK;
}

static void eng_destroy_scratch(void* state, void* scratch) {
    engine_state_t* st = (engine_state_t*)state;
    append_log(st, "destroy_scratch");
    free(scratch);
}

static ads_status_t eng_scan_window(
    void* state,
    const void* prog_ptr,
    void* scratch,
    const uint8_t* data,
    size_t data_len,
    ads_engine_match_v1_t* out_matches,
    size_t matches_cap,
    size_t* out_match_count
) {
    (void)prog_ptr;
    (void)scratch;
    engine_state_t* st = (engine_state_t*)state;
    if (!st || !out_match_count) return ADS_ERR_INVALID_ARGUMENT;

    if (strcmp(st->scenario, "overflow_300") == 0) {
        const size_t needed = 300;
        *out_match_count = needed;
        if (matches_cap < needed) {
            return ADS_ERR_BUFFER_TOO_SMALL;
        }
        for (size_t i = 0; i < needed; ++i) {
            memset(&out_matches[i], 0, sizeof(ads_engine_match_v1_t));
            out_matches[i].rule_index = 0;
            out_matches[i].match_flags = ADS_ENGINE_MATCH_END_ONLY;
            out_matches[i].start = 0;
            out_matches[i].end = data_len >= 4 ? 4 : data_len;
        }
        return ADS_OK;
    }

    if (strcmp(st->scenario, "overflow_500") == 0) {
        const size_t needed = 500;
        *out_match_count = needed;
        if (matches_cap < needed) {
            return ADS_ERR_BUFFER_TOO_SMALL;
        }
        for (size_t i = 0; i < needed; ++i) {
            memset(&out_matches[i], 0, sizeof(ads_engine_match_v1_t));
            out_matches[i].rule_index = 0;
            out_matches[i].match_flags = ADS_ENGINE_MATCH_END_ONLY;
            out_matches[i].start = 0;
            out_matches[i].end = data_len >= 4 ? 4 : data_len;
        }
        return ADS_OK;
    }

    if (strcmp(st->scenario, "som_eq_end") == 0) {
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 0;
        out_matches[0].start = 4;
        out_matches[0].end = 4;
        return ADS_OK;
    }

    if (strcmp(st->scenario, "som_too_long") == 0) {
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 0;
        out_matches[0].start = 0;
        out_matches[0].end = data_len;
        return ADS_OK;
    }

    if (strcmp(st->scenario, "som_runtime_downgrade_end_only") == 0) {
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 0;
        out_matches[0].match_flags = ADS_ENGINE_MATCH_END_ONLY;
        out_matches[0].start = 999999; /* must be ignored due to runtime EndOnly flag */
        out_matches[0].end = data_len;
        return ADS_OK;
    }

    if (strcmp(st->scenario, "bad_reserved") == 0) {
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 0;
        out_matches[0].reserved[1] = 0x55;
        out_matches[0].start = 0;
        out_matches[0].end = data_len >= 4 ? 4 : data_len;
        return ADS_OK;
    }

    if (strcmp(st->scenario, "rejected_rule") == 0) {
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 1;
        out_matches[0].start = 0;
        out_matches[0].end = data_len >= 4 ? 4 : data_len;
        return ADS_OK;
    }

    if (strcmp(st->scenario, "som_gt_end") == 0) {
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 0;
        out_matches[0].start = 10;
        out_matches[0].end = 5;
        return ADS_OK;
    }

    if (strcmp(st->scenario, "som_non_utf8") == 0) {
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 0;
        out_matches[0].start = 1; /* mid-codepoint in 2-byte Cyrillic */
        out_matches[0].end = data_len;
        return ADS_OK;
    }

    if (strcmp(st->scenario, "end_only_fixed") == 0) {
        /* Emit match ending at every occurrence of "ABCD" with garbage start */
        size_t found = 0;
        for (size_t i = 0; i + 4 <= data_len; ++i) {
            if (memcmp(data + i, "ABCD", 4) == 0) {
                if (found < matches_cap) {
                    memset(&out_matches[found], 0, sizeof(ads_engine_match_v1_t));
                    out_matches[found].rule_index = 0;
                    out_matches[found].match_flags = 0; /* omit flag intentionally to test authoritative rule_status */
                    out_matches[found].start = 999999; /* must be ignored for EndOnly */
                    out_matches[found].end = i + 4;
                }
                found++;
            }
        }
        *out_match_count = found;
        return found > matches_cap ? ADS_ERR_BUFFER_TOO_SMALL : ADS_OK;
    }

    if (strcmp(st->scenario, "end_only_var") == 0) {
        /* Emit EndOnly at data_len for variable-length match */
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 0;
        out_matches[0].match_flags = ADS_ENGINE_MATCH_END_ONLY;
        out_matches[0].start = 0;
        out_matches[0].end = data_len;
        return ADS_OK;
    }

    if (strcmp(st->scenario, "som_safe_unique") == 0) {
        /* Emit SomLeftmost for "TOK-" + 4 digits */
        size_t found = 0;
        for (size_t i = 0; i + 8 <= data_len; ++i) {
            if (memcmp(data + i, "TOK-", 4) == 0) {
                if (found < matches_cap) {
                    memset(&out_matches[found], 0, sizeof(ads_engine_match_v1_t));
                    out_matches[found].rule_index = 0;
                    out_matches[found].start = i;
                    out_matches[found].end = i + 8;
                }
                found++;
            }
        }
        *out_match_count = found;
        return found > matches_cap ? ADS_ERR_BUFFER_TOO_SMALL : ADS_OK;
    }

    if (strcmp(st->scenario, "som_overlap_stripe") == 0) {
        /* Emit single SOM_LEFTMOST match [0, data_len) on "9999 |378282246310005" */
        *out_match_count = 1;
        if (matches_cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
        memset(&out_matches[0], 0, sizeof(ads_engine_match_v1_t));
        out_matches[0].rule_index = 0;
        out_matches[0].start = 0;
        out_matches[0].end = data_len;
        return ADS_OK;
    }

    *out_match_count = 0;
    return ADS_OK;
}

static const ads_engine_ops_v1_t ENG_OPS = {
    .struct_size = ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    .compile_rules = eng_compile_rules,
    .destroy_program = eng_destroy_program,
    .new_scratch = eng_new_scratch,
    .destroy_scratch = eng_destroy_scratch,
    .scan_window = eng_scan_window,
    .probe_platform = eng_probe_platform,
    .get_program_info = eng_get_program_info,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ENGINE;
    out_desc->flags = ADS_ABI_MINOR_V1_3;
    out_desc->id_utf8 = "test.engine.v13";
    out_desc->version_utf8 = "1.3.0";
    out_desc->init = eng_init;
    out_desc->shutdown = eng_shutdown;
    out_desc->ops = &ENG_OPS;
    return ADS_OK;
}
"#;

const CONNECTOR_V1_1_C: &str = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdlib.h>

static ads_status_t conn_v11_init(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t len, void** out_state) {
    (void)host; (void)cfg; (void)len; (void)out_state;
    /* Must never be reached when ABI is too old! */
    abort();
}

static ads_status_t conn_v11_discover(void* s, const ads_discover_callbacks_v1_t* cb) { (void)s; (void)cb; return ADS_OK; }
static ads_status_t conn_v11_open(void* s, const char* k, size_t kl, uint32_t m, void** out) { (void)s; (void)k; (void)kl; (void)m; (void)out; return ADS_OK; }
static ads_status_t conn_v11_next(void* s, void* h, const ads_record_row_v1_t** r, size_t* c) { (void)s; (void)h; (void)r; *c = 0; return ADS_OK; }
static void conn_v11_close(void* s, void* h) { (void)s; (void)h; }
static ads_status_t conn_v11_fetch(void* s, const char* u, size_t ul, const uint8_t* j, size_t jl, ads_mutable_slice_v1_t* b) { (void)s; (void)u; (void)ul; (void)j; (void)jl; (void)b; return ADS_OK; }

static const ads_connector_ops_v1_t CONN_V11_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE,
    .discover = conn_v11_discover,
    .open_object = conn_v11_open,
    .next_row_batch = conn_v11_next,
    .close_object = conn_v11_close,
    .fetch_locator_slice = conn_v11_fetch,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "test.connector.v11";
    out_desc->version_utf8 = "1.1.0";
    out_desc->init = conn_v11_init;
    out_desc->shutdown = NULL;
    out_desc->ops = &CONN_V11_OPS;
    return ADS_OK;
}
"#;

const CONNECTOR_V1_4_MISSING_REQ_C: &str = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdlib.h>

static ads_status_t conn_init_abort(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t len, void** out_state) {
    (void)host; (void)cfg; (void)len; (void)out_state;
    /* Must never be reached when required v1.4 callbacks are NULL! */
    abort();
}

static void conn_close(void* s, void* h) { (void)s; (void)h; }
static ads_status_t conn_caps(void* s, ads_connector_capabilities_v1_4_t* c) { (void)s; (void)c; return ADS_OK; }
static ads_status_t conn_open_v2(void* s, const ads_host_api_v1_t* host, const char* k, size_t kl, const ads_connector_open_opts_v1_4_t* o, void** out) {
    (void)s; (void)host; (void)k; (void)kl; (void)o; (void)out; return ADS_OK;
}
static ads_status_t conn_meta(void* s, void* h, ads_connector_object_meta_v1_4_t* m) { (void)s; (void)h; (void)m; return ADS_OK; }
static ads_status_t conn_resolve(void* s, const char* u, size_t ul, ads_mutable_slice_v1_t* out) { (void)s; (void)u; (void)ul; (void)out; return ADS_OK; }

static const ads_connector_ops_v1_t CONN_MISSING_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    .close_object = conn_close,
    .get_capabilities = conn_caps,
    .discover_v2 = NULL, /* intentionally missing */
    .open_object_v2 = conn_open_v2,
    .get_object_meta = conn_meta,
    .resolve_uri_to_key = conn_resolve,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_4;
    out_desc->id_utf8 = "test.connector.missing_req";
    out_desc->version_utf8 = "1.4.0";
    out_desc->init = conn_init_abort;
    out_desc->shutdown = NULL;
    out_desc->ops = &CONN_MISSING_OPS;
    return ADS_OK;
}
"#;

const CONNECTOR_V1_4_BAD_CAPS_C: &str = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <string.h>

static void conn_close(void* s, void* h) { (void)s; (void)h; }
static ads_status_t conn_caps(void* s, ads_connector_capabilities_v1_4_t* out) {
    (void)s;
    out->struct_size = ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE;
    out->cap_flags = ADS_CONNECTOR_CAP_WRITE_BACK | ADS_CONNECTOR_CAP_BYTE_READ;
    out->max_concurrent_opens = 4;
    out->reserved = 0;
    out->uri_schemes_utf8 = "mock";
    out->uri_schemes_len = 4;
    return ADS_OK;
}
static ads_status_t conn_discover_v2(void* s, const ads_host_api_v1_t* host, const ads_connector_discover_ctx_v1_4_t* ctx, const ads_discover_callbacks_v1_t* cb) {
    (void)s; (void)host; (void)ctx; (void)cb; return ADS_OK;
}
static ads_status_t conn_open_v2(void* s, const ads_host_api_v1_t* host, const char* k, size_t kl, const ads_connector_open_opts_v1_4_t* o, void** out) {
    (void)s; (void)host; (void)k; (void)kl; (void)o; (void)out; return ADS_OK;
}
static ads_status_t conn_meta(void* s, void* h, ads_connector_object_meta_v1_4_t* m) { (void)s; (void)h; (void)m; return ADS_OK; }
static ads_status_t conn_resolve(void* s, const char* u, size_t ul, ads_mutable_slice_v1_t* out) { (void)s; (void)u; (void)ul; (void)out; return ADS_OK; }

static const ads_connector_ops_v1_t CONN_BAD_CAPS_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    .close_object = conn_close,
    .get_capabilities = conn_caps,
    .discover_v2 = conn_discover_v2,
    .open_object_v2 = conn_open_v2,
    .get_object_meta = conn_meta,
    .resolve_uri_to_key = conn_resolve,
    .read_bytes = NULL,
    .write_object = NULL, /* declared WRITE_BACK but NULL */
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_4;
    out_desc->id_utf8 = "test.connector.bad_caps";
    out_desc->version_utf8 = "1.4.0";
    out_desc->init = NULL;
    out_desc->shutdown = NULL;
    out_desc->ops = &CONN_BAD_CAPS_OPS;
    return ADS_OK;
}
"#;

const CONNECTOR_V1_4_FULL_C: &str = r#"
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t cap_flags;
    char trace_path[512];
    char scenario[64];
} conn_state_t;

typedef struct {
    uint32_t mode;
    char key[128];
    void* cancel_ctx;
    uint8_t (*check_cancelled)(void*);
    size_t read_pos;
    size_t batch_idx;
    char payload[256];
    size_t payload_len;
    char etag[64];
    char cursor_buf[64];
    ads_locator_segment_v1_2_t loc_seg;
    ads_record_field_v1_2_t field;
    ads_record_row_v1_4_t row;
} conn_handle_t;

static void append_trace(const conn_state_t* st, const char* line) {
    if (!st || st->trace_path[0] == '\0') return;
    FILE* f = fopen(st->trace_path, "a");
    if (f) {
        fprintf(f, "%s\n", line);
        fclose(f);
    }
}

static void parse_json_str(const char* json, size_t len, const char* key, char* out, size_t out_cap) {
    out[0] = '\0';
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char* p = strstr(json, pat);
    if (!p || (size_t)(p - json) >= len) return;
    p += strlen(pat);
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_cap) {
        out[i++] = *p++;
    }
    out[i] = '\0';
}

static ads_status_t conn_init(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t cfg_len, void** out_state) {
    (void)host;
    conn_state_t* st = (conn_state_t*)calloc(1, sizeof(conn_state_t));
    if (!st) return ADS_ERR_RESOURCE_LIMIT;
    st->cap_flags = ADS_CONNECTOR_CAP_RECORD_STREAM
        | ADS_CONNECTOR_CAP_BYTE_READ
        | ADS_CONNECTOR_CAP_RANDOM_ACCESS
        | ADS_CONNECTOR_CAP_WRITE_BACK
        | ADS_CONNECTOR_CAP_CURSOR_RESUME
        | ADS_CONNECTOR_CAP_TEST_CONNECTION
        | ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN;
    if (cfg && cfg_len > 0) {
        char* buf = (char*)malloc(cfg_len + 1);
        if (buf) {
            memcpy(buf, cfg, cfg_len);
            buf[cfg_len] = '\0';
            parse_json_str(buf, cfg_len, "trace_path", st->trace_path, sizeof(st->trace_path));
            parse_json_str(buf, cfg_len, "scenario", st->scenario, sizeof(st->scenario));
            if (strcmp(st->scenario, "byte_only") == 0) {
                st->cap_flags = ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS | ADS_CONNECTOR_CAP_WRITE_BACK | ADS_CONNECTOR_CAP_TEST_CONNECTION;
            } else if (strcmp(st->scenario, "seq_only") == 0) {
                st->cap_flags = ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_TEST_CONNECTION;
            }
            free(buf);
        }
    }
    *out_state = st;
    return ADS_OK;
}

static void conn_shutdown(void* state) {
    conn_state_t* st = (conn_state_t*)state;
    if (st) {
        append_trace(st, "shutdown");
        free(st);
    }
}

static ads_status_t conn_get_caps(void* state, ads_connector_capabilities_v1_4_t* out_caps) {
    conn_state_t* st = (conn_state_t*)state;
    out_caps->struct_size = ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE;
    out_caps->cap_flags = st ? st->cap_flags : 0;
    out_caps->max_concurrent_opens = 8;
    out_caps->reserved = 0;
    out_caps->uri_schemes_utf8 = "mock;mocks";
    out_caps->uri_schemes_len = 10;
    return ADS_OK;
}

static ads_status_t conn_test_connection(
    void* state,
    const ads_host_api_v1_t* host,
    void* cancel_ctx,
    uint8_t (*check_cancelled)(void*),
    ads_mutable_slice_v1_t* out_detail
) {
    (void)host;
    conn_state_t* st = (conn_state_t*)state;
    if (check_cancelled && check_cancelled(cancel_ctx)) {
        return ADS_ERR_CANCELLED;
    }
    if (st && strcmp(st->scenario, "test_conn_huge") == 0) {
        out_detail->len = 10 * 1024 * 1024; /* exceeds 64 KiB cap */
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    if (st && strcmp(st->scenario, "test_conn_large") == 0) {
        size_t need = 5000;
        if (out_detail->cap < need) {
            out_detail->len = need;
            return ADS_ERR_BUFFER_TOO_SMALL;
        }
        memset(out_detail->ptr, 'A', need);
        out_detail->len = need;
        return ADS_OK;
    }
    const char* msg = "connected-ok";
    size_t len = strlen(msg);
    if (out_detail->cap < len) {
        out_detail->len = len;
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_detail->ptr, msg, len);
    out_detail->len = len;
    return ADS_OK;
}

static ads_status_t conn_discover_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_connector_discover_ctx_v1_4_t* ctx,
    const ads_discover_callbacks_v1_t* cb
) {
    conn_state_t* st = (conn_state_t*)state;
    (void)host; (void)ctx;
    if (cb->check_cancelled && cb->check_cancelled(cb->ctx)) {
        return ADS_ERR_CANCELLED;
    }
    if (st && strcmp(st->scenario, "truncated_discover_obj") == 0) {
        struct { uint32_t struct_size; } tiny = { 4 };
        return cb->on_object(cb->ctx, (const ads_discovered_object_v1_t*)&tiny);
    }
    ads_discovered_object_v1_t obj;
    memset(&obj, 0, sizeof(obj));
    obj.struct_size = sizeof(obj);
    obj.has_mtime_ns = 1;
    obj.mtime_ns = 1700000000;
    obj.total_bytes = 26;
    obj.uri_utf8 = "mock://bucket/alpha.txt";
    obj.uri_len = strlen(obj.uri_utf8);
    obj.source_id_utf8 = "mock-src";
    obj.source_id_len = strlen(obj.source_id_utf8);
    obj.file_name_utf8 = "alpha.txt";
    obj.file_name_len = 9;
    obj.extension_utf8 = "txt";
    obj.extension_len = 3;
    obj.opaque_key_utf8 = "bucket/alpha.txt";
    obj.opaque_key_len = strlen(obj.opaque_key_utf8);
    obj.etag_or_inode_utf8 = "etag-alpha";
    obj.etag_or_inode_len = strlen(obj.etag_or_inode_utf8);

    ads_status_t rc = cb->on_object(cb->ctx, &obj);
    if (rc != ADS_OK) return rc;

    if (cb->on_skipped) {
        rc = cb->on_skipped(cb->ctx, 512, ADS_SKIP_REASON_PRE_SCAN_FILTERED);
        if (rc != ADS_OK) return rc;
    }
    if (cb->on_error) {
        const char* err_uri = "mock://bucket/denied.txt";
        const char* err_msg = "access denied";
        rc = cb->on_error(cb->ctx, err_uri, strlen(err_uri), 1, err_msg, strlen(err_msg));
        if (rc != ADS_OK) return rc;
    }
    return ADS_OK;
}

static ads_status_t conn_open_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const char* opaque_key,
    size_t opaque_key_len,
    const ads_connector_open_opts_v1_4_t* opts,
    void** out_handle
) {
    (void)state; (void)host;
    if (opts->check_cancelled && opts->check_cancelled(opts->cancel_ctx)) {
        return ADS_ERR_CANCELLED;
    }
    if (opts->resume_cursor_utf8 && opts->resume_cursor_len == 10 &&
        memcmp(opts->resume_cursor_utf8, "bad_cursor", 10) == 0) {
        return ADS_ERR_CURSOR_INVALID;
    }
    conn_handle_t* h = (conn_handle_t*)calloc(1, sizeof(conn_handle_t));
    if (!h) return ADS_ERR_RESOURCE_LIMIT;
    h->mode = opts->mode;
    size_t klen = opaque_key_len < sizeof(h->key) - 1 ? opaque_key_len : sizeof(h->key) - 1;
    memcpy(h->key, opaque_key, klen);
    h->key[klen] = '\0';
    h->cancel_ctx = opts->cancel_ctx;
    h->check_cancelled = opts->check_cancelled;
    const char* data = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    memcpy(h->payload, data, 26);
    h->payload_len = 26;
    snprintf(h->etag, sizeof(h->etag), "etag-%s", h->key);
    if (opts->resume_cursor_utf8 && opts->resume_cursor_len == 8 &&
        memcmp(opts->resume_cursor_utf8, "cursor-1", 8) == 0) {
        h->batch_idx = 1;
    }
    *out_handle = h;
    return ADS_OK;
}

static void conn_close(void* state, void* handle) {
    conn_state_t* st = (conn_state_t*)state;
    conn_handle_t* h = (conn_handle_t*)handle;
    append_trace(st, "close_object");
    if (h) {
        free(h);
    }
}

static ads_status_t conn_get_meta(void* state, void* handle, ads_connector_object_meta_v1_4_t* out_meta) {
    (void)state;
    conn_handle_t* h = (conn_handle_t*)handle;
    out_meta->struct_size = ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE;
    out_meta->has_total_len = 1;
    out_meta->has_mtime_ns = 1;
    out_meta->supports_random_access =
        (h->mode == ADS_CONNECTOR_OPEN_RANDOM_ACCESS && strcmp(h->key, "no_ra_obj") != 0) ? 1 : 0;
    out_meta->reserved = 0;
    out_meta->total_len = h->payload_len;
    out_meta->mtime_ns = 1700000123;
    out_meta->etag_or_inode_utf8 = h->etag;
    out_meta->etag_or_inode_len = strlen(h->etag);
    out_meta->content_type_utf8 = "text/plain";
    out_meta->content_type_len = 10;
    return ADS_OK;
}

static ads_status_t conn_read_bytes(void* state, void* handle, uint8_t* out_buf, size_t max_bytes, size_t* out_read) {
    (void)state;
    conn_handle_t* h = (conn_handle_t*)handle;
    if (h->check_cancelled && h->check_cancelled(h->cancel_ctx)) {
        return ADS_ERR_CANCELLED;
    }
    if (h->read_pos >= h->payload_len) {
        *out_read = 0;
        return ADS_OK;
    }
    size_t avail = h->payload_len - h->read_pos;
    size_t n = avail < max_bytes ? avail : max_bytes;
    memcpy(out_buf, h->payload + h->read_pos, n);
    h->read_pos += n;
    *out_read = n;
    return ADS_OK;
}

static ads_status_t conn_read_bytes_at(void* state, void* handle, uint64_t offset, uint8_t* out_buf, size_t max_bytes, size_t* out_read) {
    (void)state;
    conn_handle_t* h = (conn_handle_t*)handle;
    if (h->check_cancelled && h->check_cancelled(h->cancel_ctx)) {
        return ADS_ERR_CANCELLED;
    }
    if (strcmp(h->key, "unsupported_ra") == 0) {
        return ADS_ERR_UNSUPPORTED;
    }
    if (offset >= h->payload_len) {
        *out_read = 0;
        return ADS_OK;
    }
    size_t avail = h->payload_len - (size_t)offset;
    size_t n = avail < max_bytes ? avail : max_bytes;
    memcpy(out_buf, h->payload + (size_t)offset, n);
    *out_read = n;
    return ADS_OK;
}

static ads_status_t conn_next_row_batch_v2(
    void* state,
    void* handle,
    const ads_record_row_v1_4_t** out_rows,
    size_t* out_row_count,
    const char** out_cursor_utf8,
    size_t* out_cursor_len
) {
    (void)state;
    conn_handle_t* h = (conn_handle_t*)handle;
    if (h->check_cancelled && h->check_cancelled(h->cancel_ctx)) {
        return ADS_ERR_CANCELLED;
    }
    if (h->batch_idx >= 2) {
        *out_rows = NULL;
        *out_row_count = 0;
        *out_cursor_utf8 = NULL;
        *out_cursor_len = 0;
        return ADS_OK;
    }
    h->batch_idx++;
    if (strcmp(h->key, "empty_page") == 0 && h->batch_idx == 1) {
        snprintf(h->cursor_buf, sizeof(h->cursor_buf), "cursor-empty");
        *out_rows = NULL;
        *out_row_count = 0;
        *out_cursor_utf8 = h->cursor_buf;
        *out_cursor_len = strlen(h->cursor_buf);
        return ADS_OK;
    }
    snprintf(h->cursor_buf, sizeof(h->cursor_buf), "cursor-%zu", h->batch_idx);

    memset(&h->loc_seg, 0, sizeof(h->loc_seg));
    h->loc_seg.struct_size = ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE;
    h->loc_seg.kind = ADS_LOCATOR_DB_RECORD;
    h->loc_seg.schema_utf8 = "public";
    h->loc_seg.schema_len = 6;
    h->loc_seg.primary_utf8 = "users";
    h->loc_seg.primary_len = 5;
    h->loc_seg.secondary_utf8 = (h->batch_idx == 1) ? "id=101" : "id=102";
    h->loc_seg.secondary_len = 6;
    h->loc_seg.column_utf8 = "email";
    h->loc_seg.column_len = 5;

    memset(&h->field, 0, sizeof(h->field));
    h->field.struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
    h->field.name_utf8 = "email";
    h->field.name_len = 5;
    h->field.value_utf8 = (h->batch_idx == 1) ? "alice@example.com" : "bob@example.com";
    h->field.value_len = strlen(h->field.value_utf8);
    h->field.locator_segments = &h->loc_seg;
    h->field.locator_segment_count = 1;

    h->row.struct_size = ADS_RECORD_ROW_V1_4_STRUCT_SIZE;
    h->row.reserved = 0;
    h->row.fields = &h->field;
    h->row.field_count = 1;

    *out_rows = &h->row;
    *out_row_count = 1;
    *out_cursor_utf8 = h->cursor_buf;
    *out_cursor_len = strlen(h->cursor_buf);
    return ADS_OK;
}

static ads_status_t conn_fetch_locator_slice(
    void* state,
    const char* uri,
    size_t uri_len,
    const uint8_t* segs_json,
    size_t segs_json_len,
    ads_mutable_slice_v1_t* out_buf
) {
    (void)state; (void)uri; (void)uri_len; (void)segs_json; (void)segs_json_len;
    const char* val = "alice@example.com";
    size_t len = strlen(val);
    if (out_buf->cap < len) {
        out_buf->len = len;
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_buf->ptr, val, len);
    out_buf->len = len;
    return ADS_OK;
}

static ads_status_t conn_write_object(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_connector_write_req_v1_4_t* req,
    ads_connector_write_result_v1_4_t* out_res
) {
    (void)state; (void)host;
    if (req->opaque_key_len == 18 && memcmp(req->opaque_key_utf8, "cancel_during_read", 18) == 0) {
        uint8_t tmp[16];
        size_t n = 0;
        return req->read(req->reader_ctx, tmp, sizeof(tmp), &n);
    }
    if (req->opaque_key_len == 17 && memcmp(req->opaque_key_utf8, "check_read_io_err", 17) == 0) {
        uint8_t tmp[16];
        size_t n = 9999;
        ads_status_t rc = req->read(req->reader_ctx, tmp, sizeof(tmp), &n);
        if (rc != ADS_ERR_IO || n != 0) {
            return ADS_ERR_INTERNAL_PANIC;
        }
        return rc;
    }
    if (req->opaque_key_len == 21 && memcmp(req->opaque_key_utf8, "check_read_buf_zeroed", 21) == 0) {
        uint8_t tmp[16];
        memset(tmp, 0xCC, sizeof(tmp));
        size_t n = 9999;
        ads_status_t rc = req->read(req->reader_ctx, tmp, sizeof(tmp), &n);
        if (rc != ADS_OK || n != 0) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        out_res->struct_size = ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE;
        out_res->new_size_bytes = 0;
        out_res->new_etag_buf.len = 0;
        out_res->backup_uri_buf.len = 0;
        return ADS_OK;
    }
    if (req->opaque_key_len == 16 && memcmp(req->opaque_key_utf8, "check_empty_etag", 16) == 0) {
        if (req->has_expected_etag != 1 || req->expected_etag_utf8 == NULL || req->expected_etag_len != 0) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        out_res->struct_size = ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE;
        out_res->new_size_bytes = 0;
        const char* etag = "empty-etag-ok";
        memcpy(out_res->new_etag_buf.ptr, etag, strlen(etag));
        out_res->new_etag_buf.len = strlen(etag);
        out_res->backup_uri_buf.len = 0;
        return ADS_OK;
    }
    if (req->opaque_key_len == 15 && memcmp(req->opaque_key_utf8, "check_none_etag", 15) == 0) {
        if (req->has_expected_etag != 0 || req->expected_etag_utf8 != NULL || req->expected_etag_len != 0) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        out_res->struct_size = ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE;
        out_res->new_size_bytes = 0;
        const char* etag = "none-etag-ok";
        memcpy(out_res->new_etag_buf.ptr, etag, strlen(etag));
        out_res->new_etag_buf.len = strlen(etag);
        out_res->backup_uri_buf.len = 0;
        return ADS_OK;
    }
    if (req->check_cancelled && req->check_cancelled(req->reader_ctx)) {
        return ADS_ERR_CANCELLED;
    }
    if (req->opaque_key_len == 14 && memcmp(req->opaque_key_utf8, "err_after_read", 14) == 0) {
        uint8_t tmp[16];
        size_t n = 0;
        ads_status_t rc = req->read(req->reader_ctx, tmp, sizeof(tmp), &n);
        if (rc != ADS_OK) return rc;
        out_res->backup_uri_buf.len = 5000;
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    /* Map special keys err_16..err_23 to status codes 16..23 before reading */
    if (req->opaque_key_len == 6 && memcmp(req->opaque_key_utf8, "err_", 4) == 0) {
        int code = (req->opaque_key_utf8[4] - '0') * 10 + (req->opaque_key_utf8[5] - '0');
        return code;
    }
    /* Test backup_uri_buf resize BEFORE any mutation/read */
    if (req->opaque_key_len == 12 &&
        memcmp(req->opaque_key_utf8, "large_backup", 12) == 0) {
        size_t need = 5000;
        if (out_res->backup_uri_buf.cap < need) {
            out_res->backup_uri_buf.len = need;
            return ADS_ERR_BUFFER_TOO_SMALL;
        }
    }

    /* Stream all bytes from reader */
    uint8_t chunk[64];
    uint64_t total = 0;
    for (;;) {
        if (req->check_cancelled && req->check_cancelled(req->reader_ctx)) {
            return ADS_ERR_CANCELLED;
        }
        size_t n = 0;
        ads_status_t rc = req->read(req->reader_ctx, chunk, sizeof(chunk), &n);
        if (rc != ADS_OK) return rc;
        if (n == 0) break;
        total += n;
    }

    out_res->struct_size = ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE;
    out_res->has_new_mtime_ns = 1;
    out_res->new_mtime_ns = 1700000999;
    out_res->has_new_sha256 = 1;
    memset(out_res->new_content_sha256, 0xAB, 32);
    out_res->new_size_bytes = total;

    if (req->opaque_key_len == 13 && memcmp(req->opaque_key_utf8, "truncate_etag", 13) == 0) {
        memset(out_res->new_etag_buf.ptr, 'E', out_res->new_etag_buf.cap);
        out_res->new_etag_buf.len = out_res->new_etag_buf.cap;
        out_res->new_etag_truncated = 1;
    } else if (req->opaque_key_len == 18 && memcmp(req->opaque_key_utf8, "truncate_etag_utf8", 18) == 0) {
        /* Valid prefix "etag-" followed by first 2 bytes of 3-byte UTF-8 U+20AC (0xE2 0x82 0xAC) */
        const uint8_t partial[] = { 'e', 't', 'a', 'g', '-', 0xE2, 0x82 };
        memcpy(out_res->new_etag_buf.ptr, partial, sizeof(partial));
        out_res->new_etag_buf.len = sizeof(partial);
        out_res->new_etag_truncated = 1;
    } else if (req->opaque_key_len == 16 && memcmp(req->opaque_key_utf8, "invalid_etag_mid", 16) == 0) {
        /* Invalid byte 0xFF in the middle — must still be rejected even with new_etag_truncated == 1 */
        const uint8_t bad[] = { 'e', 't', 0xFF, 'a', 'g' };
        memcpy(out_res->new_etag_buf.ptr, bad, sizeof(bad));
        out_res->new_etag_buf.len = sizeof(bad);
        out_res->new_etag_truncated = 1;
    } else {
        const char* etag = "new-etag-42";
        size_t elen = strlen(etag);
        memcpy(out_res->new_etag_buf.ptr, etag, elen);
        out_res->new_etag_buf.len = elen;
        out_res->new_etag_truncated = 0;
    }

    if (req->create_backup_copy) {
        if (req->opaque_key_len == 12 && memcmp(req->opaque_key_utf8, "large_backup", 12) == 0) {
            memset(out_res->backup_uri_buf.ptr, 'B', 5000);
            out_res->backup_uri_buf.len = 5000;
        } else {
            const char* b = "mock://bucket/alpha.txt.bak";
            size_t blen = strlen(b);
            memcpy(out_res->backup_uri_buf.ptr, b, blen);
            out_res->backup_uri_buf.len = blen;
        }
    } else {
        out_res->backup_uri_buf.len = 0;
    }

    return ADS_OK;
}

static ads_status_t conn_resolve_uri(
    void* state,
    const char* uri,
    size_t uri_len,
    ads_mutable_slice_v1_t* out_key
) {
    (void)state;
    if (uri_len == 11 && memcmp(uri, "mock://huge", 11) == 0) {
        out_key->len = 10 * 1024 * 1024; /* exceeds 64 KiB cap */
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    if (uri_len == 12 && memcmp(uri, "mock://large", 12) == 0) {
        size_t need = 5000;
        if (out_key->cap < need) {
            out_key->len = need;
            return ADS_ERR_BUFFER_TOO_SMALL;
        }
        memset(out_key->ptr, 'K', need);
        out_key->len = need;
        return ADS_OK;
    }
    if (uri_len > 7 && memcmp(uri, "mock://", 7) == 0) {
        size_t klen = uri_len - 7;
        if (out_key->cap < klen) {
            out_key->len = klen;
            return ADS_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out_key->ptr, uri + 7, klen);
        out_key->len = klen;
        return ADS_OK;
    }
    return ADS_ERR_NOT_FOUND;
}

static const ads_connector_ops_v1_t CONN_FULL_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    .discover = NULL,
    .open_object = NULL,
    .next_row_batch = NULL,
    .close_object = conn_close,
    .fetch_locator_slice = conn_fetch_locator_slice,
    .get_capabilities = conn_get_caps,
    .test_connection = conn_test_connection,
    .discover_v2 = conn_discover_v2,
    .open_object_v2 = conn_open_v2,
    .get_object_meta = conn_get_meta,
    .read_bytes = conn_read_bytes,
    .read_bytes_at = conn_read_bytes_at,
    .next_row_batch_v2 = conn_next_row_batch_v2,
    .write_object = conn_write_object,
    .resolve_uri_to_key = conn_resolve_uri,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_4;
    out_desc->id_utf8 = "test.connector.v14";
    out_desc->version_utf8 = "1.4.0";
    out_desc->init = conn_init;
    out_desc->shutdown = conn_shutdown;
    out_desc->ops = &CONN_FULL_OPS;
    return ADS_OK;
}
"#;

const CONNECTOR_V1_5_FULL_C: &str = r#"
#include "ads_plugin.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    int disable_multi_root;
} conn15_state_t;

static ads_status_t conn15_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    (void)host;
    conn15_state_t* st = (conn15_state_t*)calloc(1, sizeof(conn15_state_t));
    if (!st) return ADS_ERR_RESOURCE_LIMIT;
    if (cfg_json && cfg_len > 0) {
        const char* needle = "no_multi_root";
        size_t nlen = strlen(needle);
        for (size_t i = 0; i + nlen <= cfg_len; ++i) {
            if (memcmp(cfg_json + i, needle, nlen) == 0) {
                st->disable_multi_root = 1;
                break;
            }
        }
    }
    *out_state = st;
    return ADS_OK;
}

static void conn15_shutdown(void* state) {
    free(state);
}

static ads_status_t conn15_get_caps(void* state, ads_connector_capabilities_v1_4_t* out_caps) {
    conn15_state_t* st = (conn15_state_t*)state;
    out_caps->struct_size = ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE;
    out_caps->cap_flags = ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_LIST_CHILDREN;
    if (!st->disable_multi_root) {
        out_caps->cap_flags |= ADS_CONNECTOR_CAP_MULTI_ROOT;
    }
    out_caps->max_concurrent_opens = 4;
    out_caps->reserved = 0;
    out_caps->uri_schemes_utf8 = "mock15";
    out_caps->uri_schemes_len = 6;
    return ADS_OK;
}

static ads_status_t conn15_discover_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_connector_discover_ctx_v1_4_t* ctx,
    const ads_discover_callbacks_v1_t* cb
) {
    (void)state;
    (void)host;
    if (!ctx || !cb || !cb->on_object) return ADS_ERR_INVALID_ARGUMENT;
    /* Emit the received selected_roots_json as the opaque_key so tests can assert exact normalization */
    const char* key = "FULL_SCAN";
    size_t key_len = 9;
    if (ctx->struct_size >= ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE &&
        ctx->selected_roots_json_utf8 && ctx->selected_roots_json_len > 0) {
        key = ctx->selected_roots_json_utf8;
        key_len = ctx->selected_roots_json_len;
    }
    ads_discovered_object_v1_t obj;
    memset(&obj, 0, sizeof(obj));
    obj.struct_size = (uint32_t)sizeof(obj);
    obj.uri_utf8 = "mock15://root";
    obj.uri_len = 13;
    obj.source_id_utf8 = "src15";
    obj.source_id_len = 5;
    obj.opaque_key_utf8 = key;
    obj.opaque_key_len = key_len;
    return cb->on_object(cb->ctx, &obj);
}

static ads_status_t conn15_open_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const char* key,
    size_t key_len,
    const ads_connector_open_opts_v1_4_t* opts,
    void** out_handle
) {
    (void)state; (void)host; (void)key; (void)key_len; (void)opts;
    *out_handle = (void*)0x1;
    return ADS_OK;
}

static void conn15_close(void* state, void* handle) {
    (void)state; (void)handle;
}

static ads_status_t conn15_get_meta(
    void* state,
    void* handle,
    ads_connector_object_meta_v1_4_t* out_meta
) {
    (void)state; (void)handle;
    memset(out_meta, 0, sizeof(*out_meta));
    out_meta->struct_size = ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE;
    return ADS_OK;
}

static ads_status_t conn15_read_bytes(
    void* state,
    void* handle,
    uint8_t* out_buf,
    size_t max_bytes,
    size_t* out_read
) {
    (void)state; (void)handle; (void)out_buf; (void)max_bytes;
    *out_read = 0;
    return ADS_OK;
}

static ads_status_t conn15_resolve_uri(
    void* state,
    const char* uri,
    size_t uri_len,
    ads_mutable_slice_v1_t* out_key
) {
    (void)state; (void)uri; (void)uri_len; (void)out_key;
    return ADS_ERR_UNSUPPORTED;
}

static ads_status_t conn15_list_children(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_connector_list_req_v1_5_t* req,
    const ads_connector_list_callbacks_v1_5_t* cb
) {
    (void)state;
    (void)host;
    if (!req || !cb || !cb->on_entry || !cb->on_page_end) {
        return ADS_ERR_INVALID_ARGUMENT;
    }
    if (req->check_cancelled && req->check_cancelled(req->cancel_ctx)) {
        return ADS_ERR_CANCELLED;
    }

    /* Emit 3 entries unless cursor == "page2" */
    if (req->cursor_utf8 && req->cursor_len == 5 && memcmp(req->cursor_utf8, "page2", 5) == 0) {
        ads_connector_child_entry_v1_5_t e;
        memset(&e, 0, sizeof(e));
        e.struct_size = ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE;
        e.entry_kind = ADS_CONNECTOR_CHILD_KIND_FILE;
        e.has_children_hint = ADS_CONNECTOR_HAS_CHILDREN_FALSE;
        e.has_size_bytes = 1;
        e.size_bytes = 1234;
        e.opaque_key_utf8 = "notes.txt";
        e.opaque_key_len = 9;
        e.display_name_utf8 = "notes.txt";
        e.display_name_len = 9;
        cb->on_entry(cb->ctx, &e);
        cb->on_page_end(cb->ctx, NULL, 0, 0);
        return ADS_OK;
    }

    const char* keys[2] = { "hr/", "finance/" };
    const char* names[2] = { "hr", "finance" };
    for (int i = 0; i < 2; ++i) {
        if (req->check_cancelled && req->check_cancelled(req->cancel_ctx)) {
            return ADS_ERR_CANCELLED;
        }
        ads_connector_child_entry_v1_5_t e;
        memset(&e, 0, sizeof(e));
        e.struct_size = ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE;
        e.entry_kind = ADS_CONNECTOR_CHILD_KIND_DIR;
        e.has_children_hint = ADS_CONNECTOR_HAS_CHILDREN_TRUE;
        e.has_item_count_hint = 1;
        e.item_count_hint = (uint64_t)(10 + i);
        e.opaque_key_utf8 = keys[i];
        e.opaque_key_len = strlen(keys[i]);
        e.display_name_utf8 = names[i];
        e.display_name_len = strlen(names[i]);
        if (cb->on_entry(cb->ctx, &e) == 0) {
            cb->on_page_end(cb->ctx, "page2", 5, 1);
            return ADS_OK;
        }
    }
    cb->on_page_end(cb->ctx, "page2", 5, 1);
    return ADS_OK;
}

static const ads_connector_ops_v1_t CONN15_FULL_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE,
    .discover = NULL,
    .open_object = NULL,
    .next_row_batch = NULL,
    .close_object = conn15_close,
    .fetch_locator_slice = NULL,
    .get_capabilities = conn15_get_caps,
    .test_connection = NULL,
    .discover_v2 = conn15_discover_v2,
    .open_object_v2 = conn15_open_v2,
    .get_object_meta = conn15_get_meta,
    .read_bytes = conn15_read_bytes,
    .read_bytes_at = NULL,
    .next_row_batch_v2 = NULL,
    .write_object = NULL,
    .resolve_uri_to_key = conn15_resolve_uri,
    .list_children = conn15_list_children,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_5;
    out_desc->id_utf8 = "test.connector.v15";
    out_desc->version_utf8 = "1.5.0";
    out_desc->init = conn15_init;
    out_desc->shutdown = conn15_shutdown;
    out_desc->ops = &CONN15_FULL_OPS;
    return ADS_OK;
}
"#;
