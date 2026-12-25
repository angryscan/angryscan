//! Release performance baselines for `ads-plugin-runtime`
//! (`PERF-06`, `PERF-07`, `PERF-14`, `PERF-16`, `PERF-17`).
//!
//! Run with:
//! `cargo test --release -p ads-plugin-runtime --test perf_baseline -- --ignored --nocapture`

#![allow(clippy::cast_precision_loss, clippy::too_many_lines)]

#[allow(dead_code)]
#[path = "integration/wasm_fixtures.rs"]
mod wasm_fixtures;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{PluginError, PluginKind};
use ads_plugin_runtime::{
    OutOfProcessPool, OutOfProcessPoolConfig, RuntimeChildStream, RuntimeExportDistinct,
    RuntimeExportFinding, RuntimeExportObject, RuntimeExportObjectStatus, RuntimeExportSink,
    RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorSink, RuntimeExtractorSource,
    RuntimeOffsetMap, RuntimeProbeInfo, RuntimeProgressInfo, RuntimeRecordField, WasmSandbox,
    WasmSandboxConfig,
};
use ads_types::LocatorSegment;
use ads_validate::Verdict;
use sha2::{Digest, Sha256};

static BENCH_LOCK: Mutex<()> = Mutex::new(());
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Default, Clone, Copy)]
struct ProcIo {
    syscr: u64,
    syscw: u64,
}

#[derive(Default, Clone, Copy)]
struct ProcMem {
    vm_rss_kb: u64,
    vm_hwm_kb: u64,
}

fn read_proc_io() -> ProcIo {
    let mut out = ProcIo::default();
    if let Ok(text) = fs::read_to_string("/proc/self/io") {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let val = v.trim().parse::<u64>().unwrap_or(0);
                match k.trim() {
                    "syscr" => out.syscr = val,
                    "syscw" => out.syscw = val,
                    _ => {}
                }
            }
        }
    }
    out
}

fn read_proc_mem() -> ProcMem {
    let mut out = ProcMem::default();
    if let Ok(text) = fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let num = v
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                match k.trim() {
                    "VmRSS" => out.vm_rss_kb = num,
                    "VmHWM" => out.vm_hwm_kb = num,
                    _ => {}
                }
            }
        }
    }
    out
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| repo_root().join("target"), PathBuf::from)
}

fn plugin_host_bin_path() -> PathBuf {
    static HOST_BIN: OnceLock<PathBuf> = OnceLock::new();
    HOST_BIN
        .get_or_init(|| {
            if let Some(p) = std::env::var_os("CARGO_BIN_EXE_ads-plugin-host")
                && !p.is_empty()
            {
                let path = PathBuf::from(p);
                if path.is_file() {
                    return path;
                }
            }
            let name = if cfg!(windows) {
                "ads-plugin-host.exe"
            } else {
                "ads-plugin-host"
            };
            let root = repo_root();
            let tdir = target_dir();
            let active_profile = if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            };
            let mut profile_dir = tdir.join(active_profile);
            if let Ok(exe) = std::env::current_exe() {
                if let Some(deps_dir) = exe.parent()
                    && deps_dir.file_name().is_some_and(|n| n == "deps")
                    && let Some(dir) = deps_dir.parent()
                {
                    profile_dir = dir.to_path_buf();
                } else {
                    for ancestor in exe.ancestors().skip(1) {
                        if ancestor.parent() == Some(tdir.as_path()) {
                            profile_dir = ancestor.to_path_buf();
                            break;
                        }
                        if ancestor.file_name().is_some_and(|n| n == "target") {
                            break;
                        }
                    }
                }
            }
            let candidate = profile_dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut cmd = Command::new(cargo);
            cmd.args([
                "build",
                "--offline",
                "-p",
                "ads-plugin-host",
                "--bin",
                "ads-plugin-host",
            ])
            .current_dir(&root);
            if !cfg!(debug_assertions) {
                cmd.arg("--release");
            }
            let status = cmd.status().expect("build ads-plugin-host");
            assert!(status.success(), "cargo build --bin ads-plugin-host failed");
            let built = profile_dir.join(name);
            if built.is_file() {
                return built;
            }
            tdir.join(active_profile).join(name)
        })
        .clone()
}

struct PerfCPlugins {
    extractor_so: PathBuf,
    exporter_so: PathBuf,
}

static PERF_C_PLUGINS: OnceLock<PerfCPlugins> = OnceLock::new();

fn compile_perf_cdylib(cache_dir: &Path, name: &str, source: &str) -> PathBuf {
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

    fs::create_dir_all(cache_dir).expect("create perf c cache dir");
    let unique = format!(
        "{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let src_path = cache_dir.join(format!("{name}.{unique}.c"));
    let tmp_out = cache_dir.join(format!("{name}.{unique}.tmp.{ext}"));
    fs::write(&src_path, source).expect("write perf c plugin");

    let include_dir = repo_root().join("spec").join("c");
    let output = Command::new("cc")
        .args([
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-I",
        ])
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&tmp_out)
        .output()
        .expect("invoke cc -O2 for perf C plugin");
    let _ = fs::remove_file(&src_path);
    assert!(
        output.status.success(),
        "cc failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if let Err(err) = fs::rename(&tmp_out, &out_path) {
        let _ = fs::remove_file(&tmp_out);
        assert!(
            out_path.is_file(),
            "publish {name} to {} failed: {err}",
            out_path.display()
        );
    }
    out_path
}

fn perf_c_plugins() -> &'static PerfCPlugins {
    PERF_C_PLUGINS.get_or_init(|| {
        let mut hasher = Sha256::new();
        hasher.update(b"perf-c-v1\0");
        let header = fs::read(repo_root().join("spec/c/ads_plugin.h")).expect("read ads_plugin.h");
        hasher.update(&header);
        hasher.update(b"\0");
        hasher.update(PERF_EXTRACTOR_C.as_bytes());
        hasher.update(b"\0");
        hasher.update(PERF_EXPORTER_C.as_bytes());
        let hash_hex = hex::encode(&hasher.finalize()[..16]);
        let dir = target_dir()
            .join("tmp")
            .join("ads-perf-c-fixtures")
            .join(hash_hex);
        PerfCPlugins {
            extractor_so: compile_perf_cdylib(&dir, "perf_extractor_v1_2", PERF_EXTRACTOR_C),
            exporter_so: compile_perf_cdylib(&dir, "perf_exporter_v1_2", PERF_EXPORTER_C),
        }
    })
}

const PERF_EXTRACTOR_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void read_worker_io(unsigned long long* syscr, unsigned long long* syscw) {
    *syscr = 0;
    *syscw = 0;
    FILE* f = fopen("/proc/self/io", "r");
    if (!f) return;
    char line[128];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long v = 0;
        if (sscanf(line, "syscr: %llu", &v) == 1) *syscr = v;
        else if (sscanf(line, "syscw: %llu", &v) == 1) *syscw = v;
    }
    fclose(f);
}

static ads_status_t ext_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    (void)host; (void)cfg_json; (void)cfg_len;
    *out_state = NULL;
    return ADS_OK;
}

static void ext_shutdown(void* state) { (void)state; }

static ads_status_t ext_get_caps(void* state, ads_extractor_capabilities_v1_2_t* out_caps) {
    (void)state;
    if (!out_caps) return ADS_ERR_INVALID_ARGUMENT;
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->struct_size = ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE;
    out_caps->supports_structured_records = 1;
    out_caps->format_name_utf8 = "perffmt";
    out_caps->format_name_len = 7;
    out_caps->supported_formats_utf8 = "perffmt";
    out_caps->supported_formats_len = 7;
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
    out_score->supported = 1;
    out_score->probe_match = ADS_PROBE_MATCH_MAGIC;
    out_score->confidence = 95;
    return ADS_OK;
}

static ads_status_t ext_extract_v1(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_extractor_sink_v1_t* sink
) {
    (void)state; (void)host; (void)source; (void)sink;
    return ADS_OK;
}

static int mode_eq(const ads_extract_context_v1_2_t* ctx, const char* s) {
    size_t n = strlen(s);
    return ctx && ctx->file_name_utf8 && ctx->file_name_len == n &&
           memcmp(ctx->file_name_utf8, s, n) == 0;
}

static ads_status_t ext_extract_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_extract_context_v1_2_t* ctx,
    const ads_extractor_sink_v1_t* sink,
    ads_extract_outcome_v1_2_t* out_outcome
) {
    (void)state; (void)host;
    if (!source || !sink || !out_outcome) return ADS_ERR_INVALID_ARGUMENT;
    memset(out_outcome, 0, sizeof(*out_outcome));
    out_outcome->struct_size = ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE;
    out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
    out_outcome->encoding_utf8 = "utf-8";
    out_outcome->encoding_len = 5;
    out_outcome->detected_format_utf8 = "perffmt";
    out_outcome->detected_format_len = 7;

    if (mode_eq(ctx, "perf_stream")) {
        const size_t chunk_cap = 256 * 1024;
        uint8_t* buf = (uint8_t*)malloc(chunk_cap);
        if (!buf) return ADS_ERR_RESOURCE_LIMIT;
        uint64_t offset = 0;
        for (;;) {
            size_t got = 0;
            ads_status_t rc = source->read(source->source_ctx, buf, chunk_cap, &got);
            if (rc != ADS_OK) {
                free(buf);
                return rc;
            }
            if (got == 0) break;
            rc = sink->emit_chunk_v2(sink->sink_ctx, buf, got, offset, 1, "utf-8", 5, NULL);
            if (rc != ADS_OK) {
                free(buf);
                return rc;
            }
            offset += (uint64_t)got;
        }
        free(buf);
        return ADS_OK;
    }

    if (mode_eq(ctx, "perf_cancel_50k")) {
        unsigned long long r0 = 0, w0 = 0, r1 = 0, w1 = 0;
        read_worker_io(&r0, &w0);
        for (int i = 0; i < 50000; ++i) {
            if (sink->check_cancelled && sink->check_cancelled(sink->sink_ctx)) {
                out_outcome->kind = ADS_EXTRACT_OUTCOME_SKIPPED;
                return ADS_OK;
            }
        }
        read_worker_io(&r1, &w1);
        char msg[128];
        int n = snprintf(
            msg, sizeof(msg), "WORKER_IO:syscr=%llu:syscw=%llu",
            (r1 >= r0) ? (r1 - r0) : 0ULL,
            (w1 >= w0) ? (w1 - w0) : 0ULL
        );
        return sink->emit_chunk_v2(sink->sink_ctx, (const uint8_t*)msg, (size_t)n, 0, 1, "utf-8", 5, NULL);
    }

    if (mode_eq(ctx, "perf_records_50k")) {
        unsigned long long r0 = 0, w0 = 0, r1 = 0, w1 = 0;
        read_worker_io(&r0, &w0);
        static const char* COL_NAMES[6] = {
            "record_id", "customer_email", "department", "phone_ext", "region_city", "status_note"
        };
        static const char* COL_VALS[6] = {
            "1004501", "user.account@corp.example.org", "FINANCE_OPS", "4412", "Moscow", "VERIFIED_CLEAN"
        };
        ads_locator_segment_v1_2_t segs[6];
        ads_record_field_v1_2_t fields[6];
        memset(segs, 0, sizeof(segs));
        memset(fields, 0, sizeof(fields));
        for (int c = 0; c < 6; ++c) {
            segs[c].struct_size = ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE;
            segs[c].kind = ADS_LOCATOR_DB_RECORD;
            segs[c].schema_utf8 = "main";
            segs[c].schema_len = 4;
            segs[c].primary_utf8 = "customers";
            segs[c].primary_len = 9;
            segs[c].secondary_utf8 = "rg=0:row=1";
            segs[c].secondary_len = 10;
            segs[c].column_utf8 = COL_NAMES[c];
            segs[c].column_len = strlen(COL_NAMES[c]);

            fields[c].struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
            fields[c].name_utf8 = COL_NAMES[c];
            fields[c].name_len = strlen(COL_NAMES[c]);
            fields[c].value_utf8 = COL_VALS[c];
            fields[c].value_len = strlen(COL_VALS[c]);
            fields[c].locator_segments = &segs[c];
            fields[c].locator_segment_count = 1;
        }
        for (int row = 0; row < 50000; ++row) {
            ads_status_t rc = sink->emit_record_batch_v2(sink->sink_ctx, fields, 6);
            if (rc != ADS_OK) return rc;
        }
        read_worker_io(&r1, &w1);
        char msg[128];
        int n = snprintf(
            msg, sizeof(msg), "WORKER_IO:syscr=%llu:syscw=%llu",
            (r1 >= r0) ? (r1 - r0) : 0ULL,
            (w1 >= w0) ? (w1 - w0) : 0ULL
        );
        return sink->emit_chunk_v2(sink->sink_ctx, (const uint8_t*)msg, (size_t)n, 0, 1, "utf-8", 5, NULL);
    }

    return ADS_OK;
}

static const ads_extractor_ops_v1_t EXT_OPS = {
    .struct_size = ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
    .probe = ext_probe,
    .extract_stream = ext_extract_v1,
    .get_capabilities = ext_get_caps,
    .extract_stream_v2 = ext_extract_v2,
    .resolve_locator_text = NULL,
    .resolve_archive_entry = NULL,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_EXTRACTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_2;
    out_desc->id_utf8 = "bench.perf.extractor";
    out_desc->version_utf8 = "1.2.0";
    out_desc->init = ext_init;
    out_desc->shutdown = ext_shutdown;
    out_desc->ops = &EXT_OPS;
    return ADS_OK;
}
"#;

const PERF_EXPORTER_C: &str = r#"
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    ads_export_sink_v1_t sink;
    unsigned long long r0;
    unsigned long long w0;
    uint8_t buf[65536];
    size_t buf_len;
} perf_exp_session_t;

static void read_worker_io(unsigned long long* syscr, unsigned long long* syscw) {
    *syscr = 0;
    *syscw = 0;
    FILE* f = fopen("/proc/self/io", "r");
    if (!f) return;
    char line[128];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long v = 0;
        if (sscanf(line, "syscr: %llu", &v) == 1) *syscr = v;
        else if (sscanf(line, "syscw: %llu", &v) == 1) *syscw = v;
    }
    fclose(f);
}

static void read_worker_mem(unsigned long long* rss_kb, unsigned long long* hwm_kb) {
    *rss_kb = 0;
    *hwm_kb = 0;
    FILE* f = fopen("/proc/self/status", "r");
    if (!f) return;
    char line[128];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long v = 0;
        if (sscanf(line, "VmRSS: %llu", &v) == 1) *rss_kb = v;
        else if (sscanf(line, "VmHWM: %llu", &v) == 1) *hwm_kb = v;
    }
    fclose(f);
}

static ads_status_t flush_session_buf(perf_exp_session_t* s) {
    if (s->buf_len == 0) return ADS_OK;
    ads_status_t rc = s->sink.write(s->sink.sink_ctx, s->buf, s->buf_len);
    s->buf_len = 0;
    return rc;
}

static ads_status_t append_bytes(perf_exp_session_t* s, const char* data, size_t len) {
    if (s->buf_len + len > sizeof(s->buf)) {
        ads_status_t rc = flush_session_buf(s);
        if (rc != ADS_OK) return rc;
    }
    if (len > sizeof(s->buf)) {
        return s->sink.write(s->sink.sink_ctx, (const uint8_t*)data, len);
    }
    memcpy(s->buf + s->buf_len, data, len);
    s->buf_len += len;
    return ADS_OK;
}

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
    perf_exp_session_t* s = (perf_exp_session_t*)calloc(1, sizeof(perf_exp_session_t));
    if (!s) return ADS_ERR_RESOURCE_LIMIT;
    s->sink = *sink;
    read_worker_io(&s->r0, &s->w0);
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
    perf_exp_session_t* s = (perf_exp_session_t*)ctx;
    if (s->sink.check_cancelled && s->sink.check_cancelled(s->sink.sink_ctx)) {
        return ADS_ERR_IO;
    }
    char line[128];
    int n = snprintf(line, sizeof(line), "O:%llu:%u\n", (unsigned long long)obj->object_id, obj->status);
    return append_bytes(s, line, (size_t)n);
}

static ads_status_t exp_write_finding_v1(void* st, void* ctx, const ads_export_finding_v1_t* f) {
    (void)st; (void)ctx; (void)f;
    return ADS_OK;
}

static ads_status_t exp_write_finding_v2(void* st, void* ctx, const ads_export_finding_v1_2_t* f) {
    (void)st;
    perf_exp_session_t* s = (perf_exp_session_t*)ctx;
    if (s->sink.check_cancelled && s->sink.check_cancelled(s->sink.sink_ctx)) {
        return ADS_ERR_IO;
    }
    char line[128];
    int n = snprintf(line, sizeof(line), "F:%llu:%u\n", (unsigned long long)f->object_id, (unsigned)f->confidence_bp);
    return append_bytes(s, line, (size_t)n);
}

static ads_status_t exp_write_distinct_v1(void* st, void* ctx, const ads_export_distinct_v1_t* d) {
    (void)st; (void)ctx; (void)d;
    return ADS_OK;
}

static ads_status_t exp_write_distinct_v2(void* st, void* ctx, const ads_export_distinct_v1_2_t* d) {
    (void)st;
    perf_exp_session_t* s = (perf_exp_session_t*)ctx;
    if (s->sink.check_cancelled && s->sink.check_cancelled(s->sink.sink_ctx)) {
        return ADS_ERR_IO;
    }
    char line[128];
    int n = snprintf(line, sizeof(line), "D:%llu:%llu\n", (unsigned long long)d->total_count, (unsigned long long)d->affected_object_count);
    return append_bytes(s, line, (size_t)n);
}

static ads_status_t exp_finish(void* st, void* ctx) {
    (void)st;
    perf_exp_session_t* s = (perf_exp_session_t*)ctx;
    ads_status_t rc = flush_session_buf(s);
    if (rc == ADS_OK) {
        unsigned long long r1 = 0, w1 = 0, rss = 0, hwm = 0;
        read_worker_io(&r1, &w1);
        read_worker_mem(&rss, &hwm);
        char stats[192];
        int n = snprintf(
            stats, sizeof(stats),
            "WORKER_STATS:syscr=%llu:syscw=%llu:rss_kb=%llu:hwm_kb=%llu\n",
            (r1 >= s->r0) ? (r1 - s->r0) : 0ULL,
            (w1 >= s->w0) ? (w1 - s->w0) : 0ULL,
            rss, hwm
        );
        rc = s->sink.write(s->sink.sink_ctx, (const uint8_t*)stats, (size_t)n);
    }
    if (rc == ADS_OK && s->sink.flush) rc = s->sink.flush(s->sink.sink_ctx);
    free(s);
    return rc;
}

static void exp_abort(void* st, void* ctx) {
    (void)st;
    free(ctx);
}

static const ads_exporter_ops_v1_t EXP_OPS = {
    .struct_size = ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE,
    .supports_streaming = 0,
    .format_id_utf8 = "perfexp",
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
    out_desc->id_utf8 = "bench.perf.exporter";
    out_desc->version_utf8 = "1.2.0";
    out_desc->init = exp_init;
    out_desc->shutdown = exp_shutdown;
    out_desc->ops = &EXP_OPS;
    return ADS_OK;
}
"#;

struct SliceSource<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceSource<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl RuntimeExtractorSource for SliceSource<'_> {
    fn total_len(&self) -> Option<u64> {
        Some(self.data.len() as u64)
    }

    fn is_random_access(&self) -> bool {
        true
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, PluginError> {
        let avail = &self.data[self.pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        Ok(n)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, PluginError> {
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= self.data.len() {
            return Ok(0);
        }
        let avail = &self.data[off..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        Ok(n)
    }
}

#[derive(Default)]
struct CountingExtractorSink {
    chunk_count: u64,
    chunk_bytes: u64,
    record_batches: u64,
    record_fields: u64,
    child_bytes: Arc<AtomicU64>,
    last_small_chunk: String,
}

struct CountingChild {
    out: Arc<AtomicU64>,
}

impl RuntimeChildStream for CountingChild {
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        self.out.fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), PluginError> {
        Ok(())
    }

    fn abort(self: Box<Self>) {}
}

impl RuntimeExtractorSink<'static> for CountingExtractorSink {
    fn emit_chunk(
        &mut self,
        text: &str,
        _base_offset: Option<u64>,
        _encoding: Option<&str>,
        _offset_map: Option<&RuntimeOffsetMap>,
    ) -> Result<(), PluginError> {
        self.chunk_count += 1;
        self.chunk_bytes += text.len() as u64;
        if text.len() <= 256 {
            self.last_small_chunk.clear();
            self.last_small_chunk.push_str(text);
        }
        Ok(())
    }

    fn push_locator(&mut self, _segment: LocatorSegment) -> Result<(), PluginError> {
        Ok(())
    }

    fn pop_locator(&mut self) {}

    fn open_child_stream(
        &mut self,
        _entry_path: &str,
        _known_len: Option<u64>,
        _locator: Option<LocatorSegment>,
        _mime_hint: Option<&str>,
    ) -> Result<Box<dyn RuntimeChildStream>, PluginError> {
        Ok(Box::new(CountingChild {
            out: Arc::clone(&self.child_bytes),
        }))
    }

    fn emit_record_batch(&mut self, fields: &[RuntimeRecordField]) -> Result<(), PluginError> {
        self.record_batches += 1;
        self.record_fields += fields.len() as u64;
        Ok(())
    }

    fn emit_progress(&mut self, _progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
        Ok(())
    }

    fn escalate(&mut self, _reason_code: u32, _detail: &str) -> Result<(), PluginError> {
        Ok(())
    }

    fn skip(&mut self, _reason_code: u32) -> Result<(), PluginError> {
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

struct CountingExportSink {
    bytes_written: Arc<AtomicU64>,
    tail: Arc<Mutex<String>>,
}

impl RuntimeExportSink for CountingExportSink {
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        self.bytes_written
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        if data.starts_with(b"WORKER_STATS:")
            && let Ok(s) = std::str::from_utf8(data)
        {
            s.trim()
                .clone_into(&mut self.tail.lock().unwrap_or_else(PoisonError::into_inner));
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

fn make_oop_pool(tmp: &Path, id: &str, kind: PluginKind, cdylib: &Path) -> OutOfProcessPool {
    let host_bin = plugin_host_bin_path();
    if !cfg!(debug_assertions) {
        assert!(
            !host_bin.components().any(|c| c.as_os_str() == "debug"),
            "release benchmark resolved debug ads-plugin-host: {}",
            host_bin.display()
        );
    }
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_secs(30),
        host_binary_override: Some(host_bin),
        ..OutOfProcessPoolConfig::default()
    };
    let pool = OutOfProcessPool::new(
        id,
        kind,
        cdylib.to_path_buf(),
        tmp.to_path_buf(),
        b"{}".to_vec(),
        governor,
        cfg,
    )
    .expect("create OutOfProcessPool");
    pool.warmup().expect("warmup OOP worker");
    pool
}

#[test]
#[ignore = "release performance baseline (PERF-06): cargo test --release -p ads-plugin-runtime --test perf_baseline perf_06_oop_extract_stream_64mib -- --ignored --nocapture"]
fn perf_06_oop_extract_stream_64mib() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let pool = make_oop_pool(
        tmp.path(),
        "bench.perf.extractor",
        PluginKind::Extractor,
        &perf_c_plugins().extractor_so,
    );

    let payload_bytes = 64 * 1024 * 1024usize;
    let payload = vec![b'A'; payload_bytes];
    let ctx = RuntimeExtractContext {
        file_name: Some(String::from("perf_stream")),
        ..RuntimeExtractContext::default()
    };

    // Warmup 1 MiB
    {
        let mut warm_src = SliceSource::new(&payload[..1024 * 1024]);
        let mut warm_sink = CountingExtractorSink::default();
        let out = pool
            .extract_stream(&mut warm_src, &ctx, &mut warm_sink, None)
            .expect("warmup stream");
        assert!(matches!(out, RuntimeExtractOutcome::Completed { .. }));
        assert_eq!(warm_sink.chunk_bytes, 1024 * 1024);
    }

    let mut src = SliceSource::new(&payload);
    let mut sink = CountingExtractorSink::default();
    let io_before = read_proc_io();
    let mem_before = read_proc_mem();
    let started = Instant::now();

    let outcome = pool
        .extract_stream(&mut src, &ctx, &mut sink, None)
        .expect("timed 64 MiB OOP extract_stream");

    let elapsed = started.elapsed();
    let io_after = read_proc_io();
    let mem_after = read_proc_mem();

    assert!(matches!(outcome, RuntimeExtractOutcome::Completed { .. }));
    assert_eq!(sink.chunk_bytes, payload_bytes as u64);

    let secs = elapsed.as_secs_f64();
    let payload_mib = payload_bytes as f64 / (1024.0 * 1024.0);
    let mib_per_sec = payload_mib / secs;
    let bidir_mib_per_sec = (payload_mib * 2.0) / secs;

    eprintln!(
        "[PERF-06] oop_extract_stream_64mib: host_bin={}, payload_mib={payload_mib:.0}, chunks={}, wall_ms={:.2}, stream_mib_per_sec={mib_per_sec:.2}, bidir_ipc_mib_per_sec={bidir_mib_per_sec:.2}, host_syscr_delta={}, host_syscw_delta={}, host_rss_kb={}->{}, host_hwm_kb={}",
        plugin_host_bin_path().display(),
        sink.chunk_count,
        secs * 1000.0,
        io_after.syscr.saturating_sub(io_before.syscr),
        io_after.syscw.saturating_sub(io_before.syscw),
        mem_before.vm_rss_kb,
        mem_after.vm_rss_kb,
        mem_after.vm_hwm_kb,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-16): cargo test --release -p ads-plugin-runtime --test perf_baseline perf_16_oop_is_cancelled_50k -- --ignored --nocapture"]
fn perf_16_oop_is_cancelled_50k() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let pool = make_oop_pool(
        tmp.path(),
        "bench.perf.extractor",
        PluginKind::Extractor,
        &perf_c_plugins().extractor_so,
    );

    let ctx = RuntimeExtractContext {
        file_name: Some(String::from("perf_cancel_50k")),
        ..RuntimeExtractContext::default()
    };
    let mut src = SliceSource::new(b"TEST");
    let mut sink = CountingExtractorSink::default();

    let io_before = read_proc_io();
    let started = Instant::now();
    let outcome = pool
        .extract_stream(&mut src, &ctx, &mut sink, None)
        .expect("timed 50k is_cancelled checks");
    let elapsed = started.elapsed();
    let io_after = read_proc_io();

    assert!(matches!(outcome, RuntimeExtractOutcome::Completed { .. }));
    let checks = 50_000u64;
    let secs = elapsed.as_secs_f64();
    eprintln!(
        "[PERF-16] oop_is_cancelled_50k: checks={checks}, wall_ms={:.2}, checks_per_sec={:.0}, ns_per_check={:.1}, host_syscr_delta={}, host_syscw_delta={}, worker_telemetry={}",
        secs * 1000.0,
        checks as f64 / secs,
        (secs * 1_000_000_000.0) / checks as f64,
        io_after.syscr.saturating_sub(io_before.syscr),
        io_after.syscw.saturating_sub(io_before.syscw),
        sink.last_small_chunk,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-14): cargo test --release -p ads-plugin-runtime --test perf_baseline perf_14_oop_tabular_emit_record_50k_rows -- --ignored --nocapture"]
fn perf_14_oop_tabular_emit_record_50k_rows() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let pool = make_oop_pool(
        tmp.path(),
        "bench.perf.extractor",
        PluginKind::Extractor,
        &perf_c_plugins().extractor_so,
    );

    let ctx = RuntimeExtractContext {
        file_name: Some(String::from("perf_records_50k")),
        ..RuntimeExtractContext::default()
    };
    let mut src = SliceSource::new(b"TEST");
    let mut sink = CountingExtractorSink::default();

    let io_before = read_proc_io();
    let started = Instant::now();
    let outcome = pool
        .extract_stream(&mut src, &ctx, &mut sink, None)
        .expect("timed 50k emit_record_batch");
    let elapsed = started.elapsed();
    let io_after = read_proc_io();

    assert!(matches!(outcome, RuntimeExtractOutcome::Completed { .. }));
    assert_eq!(sink.record_batches, 50_000);
    assert_eq!(sink.record_fields, 300_000);

    let rows = 50_000u64;
    let secs = elapsed.as_secs_f64();
    eprintln!(
        "[PERF-14] oop_tabular_emit_record_50k: rows={rows}, cols=6, wall_ms={:.2}, rows_per_sec={:.0}, fields_per_sec={:.0}, host_syscr_delta={}, host_syscw_delta={}, worker_telemetry={}",
        secs * 1000.0,
        rows as f64 / secs,
        sink.record_fields as f64 / secs,
        io_after.syscr.saturating_sub(io_before.syscr),
        io_after.syscw.saturating_sub(io_before.syscw),
        sink.last_small_chunk,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-17): cargo test --release -p ads-plugin-runtime --test perf_baseline perf_17_oop_export_session_60k_items -- --ignored --nocapture"]
fn perf_17_oop_export_session_60k_items() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let pool = make_oop_pool(
        tmp.path(),
        "bench.perf.exporter",
        PluginKind::Exporter,
        &perf_c_plugins().exporter_so,
    );

    let obj = RuntimeExportObject {
        status: RuntimeExportObjectStatus::Affected,
        object_id: 1,
        source_uri: String::from("file:///corp/finance/quarterly_report.xlsx"),
        format: Some(String::from("xlsx")),
        total_bytes: 65_536,
        finding_count: 2,
        scanned_bytes: 65_536,
        distinct_value_count: 2,
        skip_reason: None,
        error_message: None,
    };
    let finding = RuntimeExportFinding {
        severity: 3,
        confidence_bp: 9500,
        object_id: 1,
        source_uri: String::from("file:///corp/finance/quarterly_report.xlsx"),
        format: Some(String::from("xlsx")),
        detector_key: String::from("payment.card"),
        detector_name: String::from("Payment Card"),
        category: String::from("financial"),
        jurisdiction: Some(String::from("global")),
        masked_preview: String::from("4276-****-****-5679"),
        locator: String::from("Sheet1!C14"),
        sanitized_context: None,
        raw_value: None,
        reveal_status: 0,
        value_hmac: None,
    };
    let distinct = RuntimeExportDistinct {
        severity: 3,
        total_count: 12,
        affected_object_count: 4,
        detector_key: String::from("payment.card"),
        detector_name: String::from("Payment Card"),
        category: String::from("financial"),
        masked_preview: String::from("4276-****-****-5679"),
        raw_value: None,
        reveal_status: 0,
        value_hmac: None,
    };

    let bytes_written = Arc::new(AtomicU64::new(0));
    let worker_stats = Arc::new(Mutex::new(String::new()));
    let export_sink = Box::new(CountingExportSink {
        bytes_written: Arc::clone(&bytes_written),
        tail: Arc::clone(&worker_stats),
    });

    let num_objects = 20_000u64;
    let num_findings = 30_000u64;
    let num_distinct = 10_000u64;
    let total_items = num_objects + num_findings + num_distinct;

    let io_before = read_proc_io();
    let mem_before = read_proc_mem();
    let started = Instant::now();

    let mut session = pool
        .begin_export(br#"{"scan_id":"01JPERF17"}"#, export_sink, None)
        .expect("begin_export");
    for _ in 0..num_objects {
        session.write_object(&obj).expect("write_object");
    }
    for _ in 0..num_findings {
        session.write_finding(&finding).expect("write_finding");
    }
    for _ in 0..num_distinct {
        session.write_distinct(&distinct).expect("write_distinct");
    }
    session.finish().expect("finish export");

    let elapsed = started.elapsed();
    let io_after = read_proc_io();
    let mem_after = read_proc_mem();

    assert!(bytes_written.load(Ordering::Relaxed) > 300_000);
    let secs = elapsed.as_secs_f64();
    let worker_tail = worker_stats
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();

    eprintln!(
        "[PERF-17] oop_export_session_60k: items={total_items} (objects={num_objects}, findings={num_findings}, distinct={num_distinct}), wall_ms={:.2}, items_per_sec={:.0}, out_bytes={}, host_syscr_delta={}, host_syscw_delta={}, host_rss_kb={}->{}, host_hwm_kb={}, worker={worker_tail}",
        secs * 1000.0,
        total_items as f64 / secs,
        bytes_written.load(Ordering::Relaxed),
        io_after.syscr.saturating_sub(io_before.syscr),
        io_after.syscw.saturating_sub(io_before.syscw),
        mem_before.vm_rss_kb,
        mem_after.vm_rss_kb,
        mem_after.vm_hwm_kb,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-07): cargo test --release -p ads-plugin-runtime --test perf_baseline perf_07_wasm_sandbox_calls -- --ignored --nocapture"]
fn perf_07_wasm_sandbox_calls() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));

    let validator_sb = WasmSandbox::from_bytes(
        "bench.wasm.validator",
        PluginKind::Validator,
        wasm_fixtures::validator_wasm_bytes(),
        Arc::clone(&governor),
        WasmSandboxConfig::default(),
    )
    .expect("compile wasm validator");

    let extractor_sb = WasmSandbox::from_bytes(
        "bench.wasm.extractor",
        PluginKind::Extractor,
        wasm_fixtures::extractor_wasm_bytes(),
        governor,
        WasmSandboxConfig::default(),
    )
    .expect("compile wasm extractor");

    let probe_info = RuntimeProbeInfo {
        head: b"WASM_HEADER_MAGIC".to_vec(),
        tail: None,
        file_name: Some(String::from("sample.wasmfmt")),
        extension: Some(String::from("wasmfmt")),
        mime_hint: None,
        total_len: Some(64),
    };
    let batch_items: [&[u8]; 4] = [
        b"OK:500100732259",
        b"NO:500100732250",
        b"OK:4276380012345679",
        b"NO:000000000000",
    ];

    // Warmup
    let _ = extractor_sb.probe(&probe_info, None).expect("warmup probe");
    let _ = validator_sb
        .validate_batch("ru.inn", &batch_items, None)
        .expect("warmup validate");
    {
        let mut src = SliceSource::new(b"hello");
        let mut sink = CountingExtractorSink::default();
        let _ = extractor_sb
            .extract_stream(&mut src, &RuntimeExtractContext::default(), &mut sink, None)
            .expect("warmup extract");
    }

    let calls_per_op = 500usize;
    let io_before = read_proc_io();

    let t_probe = Instant::now();
    for _ in 0..calls_per_op {
        let score = extractor_sb.probe(&probe_info, None).expect("probe");
        assert!(score.supported);
    }
    let d_probe = t_probe.elapsed();

    let t_val = Instant::now();
    for _ in 0..calls_per_op {
        let verdicts = validator_sb
            .validate_batch("ru.inn", &batch_items, None)
            .expect("validate_batch");
        assert_eq!(
            verdicts,
            [Verdict::Pass, Verdict::Fail, Verdict::Pass, Verdict::Fail]
        );
    }
    let d_val = t_val.elapsed();

    let t_ext = Instant::now();
    for _ in 0..calls_per_op {
        let mut src = SliceSource::new(b"hello");
        let mut sink = CountingExtractorSink::default();
        let out = extractor_sb
            .extract_stream(&mut src, &RuntimeExtractContext::default(), &mut sink, None)
            .expect("extract_stream");
        assert!(matches!(out, RuntimeExtractOutcome::Completed { .. }));
        assert_eq!(sink.chunk_count, 1);
    }
    let d_ext = t_ext.elapsed();

    let io_after = read_proc_io();
    let total_elapsed = d_probe + d_val + d_ext;
    let total_calls = calls_per_op * 3;

    eprintln!(
        "[PERF-07] wasm_sandbox_calls: calls_per_op={calls_per_op}, total_calls={total_calls}, probe_ms={:.2} ({:.0} calls/s), validate_batch_ms={:.2} ({:.0} calls/s), extract_stream_ms={:.2} ({:.0} calls/s), total_wall_ms={:.2} ({:.0} calls/s), syscr_delta={}, syscw_delta={}",
        d_probe.as_secs_f64() * 1000.0,
        calls_per_op as f64 / d_probe.as_secs_f64(),
        d_val.as_secs_f64() * 1000.0,
        calls_per_op as f64 / d_val.as_secs_f64(),
        d_ext.as_secs_f64() * 1000.0,
        calls_per_op as f64 / d_ext.as_secs_f64(),
        total_elapsed.as_secs_f64() * 1000.0,
        total_calls as f64 / total_elapsed.as_secs_f64(),
        io_after.syscr.saturating_sub(io_before.syscr),
        io_after.syscw.saturating_sub(io_before.syscw),
    );
}
