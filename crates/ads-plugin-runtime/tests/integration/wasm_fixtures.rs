use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use tempfile::TempDir;

struct CompiledWasmFixtures {
    _dir: TempDir,
    extractor_component: Vec<u8>,
    validator_component: Vec<u8>,
    analyzer_component: Vec<u8>,
}

static WASM_FIXTURES: OnceLock<CompiledWasmFixtures> = OnceLock::new();

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn build_component(dir: &Path, name: &str, world: &str, rust_src: &str) -> Vec<u8> {
    let rs_path = dir.join(format!("{name}.rs"));
    let core_wasm = dir.join(format!("{name}.core.wasm"));
    let embedded_wasm = dir.join(format!("{name}.embed.wasm"));
    let comp_wasm = dir.join(format!("{name}.component.wasm"));

    std::fs::write(&rs_path, rust_src).expect("write wasm fixture .rs");

    let out = Command::new("rustc")
        .args([
            "--edition=2024",
            "--crate-type=cdylib",
            "--target=wasm32-unknown-unknown",
            "-C",
            "opt-level=s",
            "-o",
        ])
        .arg(&core_wasm)
        .arg(&rs_path)
        .output()
        .expect("invoke rustc for wasm32-unknown-unknown");
    assert!(
        out.status.success(),
        "rustc wasm32 failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let wit_dir = repo_root().join("spec").join("wit-v1_2");
    let embed = Command::new("wasm-tools")
        .args(["component", "embed", "--world", world])
        .arg(&wit_dir)
        .arg(&core_wasm)
        .arg("-o")
        .arg(&embedded_wasm)
        .output()
        .expect("invoke wasm-tools component embed");
    assert!(
        embed.status.success(),
        "wasm-tools component embed failed for {name}:\nstderr: {}",
        String::from_utf8_lossy(&embed.stderr)
    );

    let comp = Command::new("wasm-tools")
        .args(["component", "new"])
        .arg(&embedded_wasm)
        .arg("-o")
        .arg(&comp_wasm)
        .output()
        .expect("invoke wasm-tools component new");
    assert!(
        comp.status.success(),
        "wasm-tools component new failed for {name}:\nstderr: {}",
        String::from_utf8_lossy(&comp.stderr)
    );

    std::fs::read(&comp_wasm).expect("read compiled component wasm")
}

fn wasm_fixtures() -> &'static CompiledWasmFixtures {
    WASM_FIXTURES.get_or_init(|| {
        let dir = TempDir::new().expect("tempdir for wasm fixtures");
        let extractor_component = build_component(
            dir.path(),
            "test_wasm_extractor",
            "extractor-plugin",
            EXTRACTOR_WASM_RS,
        );
        let validator_component = build_component(
            dir.path(),
            "test_wasm_validator",
            "validator-plugin",
            VALIDATOR_WASM_RS,
        );
        let analyzer_component = build_component(
            dir.path(),
            "test_wasm_analyzer",
            "analyzer-plugin",
            ANALYZER_WASM_RS,
        );
        CompiledWasmFixtures {
            _dir: dir,
            extractor_component,
            validator_component,
            analyzer_component,
        }
    })
}

pub fn extractor_wasm_bytes() -> &'static [u8] {
    &wasm_fixtures().extractor_component
}

pub fn validator_wasm_bytes() -> &'static [u8] {
    &wasm_fixtures().validator_component
}

pub fn analyzer_wasm_bytes() -> &'static [u8] {
    &wasm_fixtures().analyzer_component
}

/// Pure `no_std`-style `wasm32-unknown-unknown` Component Model (`ads:plugin@1.2.0`) validator.
/// Supports normal validation (`OK:` -> Pass, else Fail), `"HANG"` (infinite loop for epoch test),
/// and `"OOM"` (memory.grow loop for `StoreLimits` test).
const VALIDATOR_WASM_RS: &str = r#"
use std::alloc::{Layout, alloc, dealloc};
use std::slice;

#[unsafe(no_mangle)]
pub extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_len: usize,
    align: usize,
    new_len: usize,
) -> *mut u8 {
    if new_len == 0 {
        return align as *mut u8;
    }
    let layout = Layout::from_size_align(new_len, align.max(1)).unwrap();
    let new_ptr = unsafe { alloc(layout) };
    if new_ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    if !old_ptr.is_null() && old_len > 0 {
        let copy_len = old_len.min(new_len);
        unsafe {
            core::ptr::copy_nonoverlapping(old_ptr, new_ptr, copy_len);
            let old_layout = Layout::from_size_align(old_len, align.max(1)).unwrap();
            dealloc(old_ptr, old_layout);
        }
    }
    new_ptr
}

#[repr(C)]
struct RetArea([u32; 8]);
static mut RET_AREA: RetArea = RetArea([0; 8]);

#[unsafe(export_name = "ads:plugin/lifecycle@1.2.0#configure")]
pub extern "C" fn configure(_ptr: *const u8, _len: usize) -> *mut u8 {
    unsafe {
        let ret = core::ptr::addr_of_mut!(RET_AREA.0) as *mut u32;
        *ret.add(0) = 0; // Ok(())
        ret as *mut u8
    }
}

/// `validate-batch(candidates: list<candidate>) -> result<list<verdict>, plugin-error>`
/// Each `candidate` is `(detector-key: string (ptr, len), bytes: list<u8> (ptr, len))` = 16 bytes.
/// Each `verdict` enum is 1 byte: `0 = pass`, `1 = fail`, `2 = unknown`.
#[unsafe(export_name = "ads:plugin/validator@1.2.0#validate-batch")]
pub extern "C" fn validate_batch(list_ptr: *const u32, list_len: usize) -> *mut u8 {
    let mut verdicts = Vec::with_capacity(list_len);
    for i in 0..list_len {
        let item = unsafe { list_ptr.add(i * 4) };
        let bytes_ptr = unsafe { *item.add(2) } as *const u8;
        let bytes_len = unsafe { *item.add(3) } as usize;
        let data = if bytes_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(bytes_ptr, bytes_len) }
        };
        if data == b"HANG" {
            // Infinite loop — must be interrupted by wasmtime epoch_interruption!
            loop {
                core::hint::spin_loop();
            }
        }
        if data == b"OOM" {
            // Attempt to grow linear memory by 512 pages (32 MiB) — rejected by StoreLimits!
            let res = core::arch::wasm32::memory_grow(0, 512);
            if res == usize::MAX {
                core::arch::wasm32::unreachable();
            }
        }
        if data == b"SHORT_VERDICTS" {
            // Deliberately return fewer verdicts than candidates (protocol violation).
            verdicts.clear();
            break;
        }
        if data.len() >= 3 && &data[..3] == b"OK:" {
            verdicts.push(0u8); // verdict::pass
        } else {
            verdicts.push(1u8); // verdict::fail
        }
    }
    let out_len = verdicts.len();
    let out_ptr = verdicts.as_mut_ptr();
    core::mem::forget(verdicts);
    unsafe {
        let ret = core::ptr::addr_of_mut!(RET_AREA.0) as *mut u32;
        *ret.add(0) = 0; // Ok
        *ret.add(1) = out_ptr as u32;
        *ret.add(2) = out_len as u32;
        ret as *mut u8
    }
}
"#;

/// Pure `no_std`-style `wasm32-unknown-unknown` Component Model (`ads:plugin@1.2.0`) analyzer.
/// Emits a `custom.secret` span whenever `"SECRET"` appears in a chunk.
const ANALYZER_WASM_RS: &str = r#"
use std::alloc::{Layout, alloc, dealloc};
use std::slice;

#[unsafe(no_mangle)]
pub extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_len: usize,
    align: usize,
    new_len: usize,
) -> *mut u8 {
    if new_len == 0 {
        return align as *mut u8;
    }
    let layout = Layout::from_size_align(new_len, align.max(1)).unwrap();
    let new_ptr = unsafe { alloc(layout) };
    if new_ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    if !old_ptr.is_null() && old_len > 0 {
        let copy_len = old_len.min(new_len);
        unsafe {
            core::ptr::copy_nonoverlapping(old_ptr, new_ptr, copy_len);
            let old_layout = Layout::from_size_align(old_len, align.max(1)).unwrap();
            dealloc(old_ptr, old_layout);
        }
    }
    new_ptr
}

#[repr(C)]
struct RetArea([u32; 8]);
static mut RET_AREA: RetArea = RetArea([0; 8]);

#[repr(C)]
struct RawChunkBatch {
    chunk_id: u64,
    data_ptr: u32,
    data_len: u32,
    has_field_name: u8,
    _pad0: [u8; 3],
    field_name_ptr: u32,
    field_name_len: u32,
    _pad1: u32,
}

#[repr(C)]
struct RawSpanFinding {
    chunk_id: u64,
    key_ptr: u32,
    key_len: u32,
    start: u32,
    end: u32,
    confidence_bp: u16,
    _pad0: [u8; 6],
    has_llr: u8,
    _pad1: [u8; 7],
    external_llr: f64,
}

#[unsafe(export_name = "ads:plugin/lifecycle@1.2.0#configure")]
pub extern "C" fn configure(_ptr: *const u8, _len: usize) -> *mut u8 {
    unsafe {
        let ret = core::ptr::addr_of_mut!(RET_AREA.0) as *mut u32;
        *ret.add(0) = 0; // Ok(())
        ret as *mut u8
    }
}

#[unsafe(export_name = "ads:plugin/analyzer@1.2.0#analyze-batch")]
pub extern "C" fn analyze_batch(list_ptr: *const RawChunkBatch, list_len: usize) -> *mut u8 {
    static KEY: &[u8] = b"custom.secret";
    let mut findings: Vec<RawSpanFinding> = Vec::new();
    for i in 0..list_len {
        let item = unsafe { &*list_ptr.add(i) };
        let data = if item.data_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(item.data_ptr as *const u8, item.data_len as usize) }
        };
        if let Some(pos) = data.windows(6).position(|w| w == b"SECRET") {
            findings.push(RawSpanFinding {
                chunk_id: item.chunk_id,
                key_ptr: KEY.as_ptr() as u32,
                key_len: KEY.len() as u32,
                start: pos as u32,
                end: (pos + 6) as u32,
                confidence_bp: 9100,
                _pad0: [0; 6],
                has_llr: 1,
                _pad1: [0; 7],
                external_llr: 2.5,
            });
        }
    }
    let out_len = findings.len();
    let out_ptr = findings.as_mut_ptr();
    core::mem::forget(findings);
    unsafe {
        let ret = core::ptr::addr_of_mut!(RET_AREA.0) as *mut u32;
        *ret.add(0) = 0; // Ok
        *ret.add(1) = out_ptr as u32;
        *ret.add(2) = out_len as u32;
        ret as *mut u8
    }
}
"#;

/// Pure `wasm32-unknown-unknown` Component Model (`ads:plugin@1.2.0`) extractor.
/// Emits:
/// 1. `extractor-event::chunk` with text `"wasm-extracted-text"`
/// 2. `extractor-event::child-open(child_id=1, entry="inner.txt")`
/// 3. `extractor-event::child-chunk(child_id=1, data=b"wasm-child-bytes")`
/// 4. `extractor-event::child-finish(1)`
/// 5. `extractor-event::completed(estimated=false, encoding=Some("utf-8"), detected-format=Some("wasmfmt"))`
///
/// Also supports `"hang"` (infinite loop) and `"oom"` (memory.grow trap) via `file-name` in `open-stream`.
const EXTRACTOR_WASM_RS: &str = r#"
use std::alloc::{Layout, alloc, dealloc};
use std::slice;
use std::sync::atomic::{AtomicU32, Ordering};

#[unsafe(no_mangle)]
pub extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_len: usize,
    align: usize,
    new_len: usize,
) -> *mut u8 {
    if new_len == 0 {
        return align as *mut u8;
    }
    let layout = Layout::from_size_align(new_len, align.max(1)).unwrap();
    let new_ptr = unsafe { alloc(layout) };
    if new_ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    if !old_ptr.is_null() && old_len > 0 {
        let copy_len = old_len.min(new_len);
        unsafe {
            core::ptr::copy_nonoverlapping(old_ptr, new_ptr, copy_len);
            let old_layout = Layout::from_size_align(old_len, align.max(1)).unwrap();
            dealloc(old_ptr, old_layout);
        }
    }
    new_ptr
}

#[repr(C, align(8))]
struct RetArea([u8; 256]);
static mut RET_AREA: RetArea = RetArea([0; 256]);

static STEP: AtomicU32 = AtomicU32::new(0);
static MODE: AtomicU32 = AtomicU32::new(0); // 0=normal, 1=hang, 2=oom

unsafe fn ret_ptr() -> *mut u8 {
    let p = core::ptr::addr_of_mut!(RET_AREA.0) as *mut u8;
    unsafe { core::ptr::write_bytes(p, 0, 256) };
    p
}

unsafe fn w_u8(base: *mut u8, off: usize, v: u8) {
    unsafe { *base.add(off) = v };
}
unsafe fn w_u32(base: *mut u8, off: usize, v: u32) {
    unsafe { (base.add(off) as *mut u32).write_unaligned(v) };
}
unsafe fn w_u64(base: *mut u8, off: usize, v: u64) {
    unsafe { (base.add(off) as *mut u64).write_unaligned(v) };
}

#[unsafe(export_name = "ads:plugin/lifecycle@1.2.0#configure")]
pub extern "C" fn configure(_ptr: *const u8, _len: usize) -> *mut u8 {
    unsafe { ret_ptr() } // tag 0 = Ok
}

/// `capabilities: func() -> result<extractor-capabilities, plugin-error>`
#[unsafe(export_name = "ads:plugin/extractor@1.2.0#capabilities")]
pub extern "C" fn capabilities() -> *mut u8 {
    unsafe {
        let p = ret_ptr();
        let fmt = b"wasmfmt";
        // Layout: [0]: ok=0; [4..12]: format-name (ptr,len); [12..20]: supported-formats list (ptr,len);
        // [20]: is-container; [21]: supports-fast-scan; [22]: supports-structured-records;
        // [23]: supports-random-access-striping; [24]: requires-random-access; [25]: supports-reveal-resolve
        static mut SUP_LIST: [u32; 2] = [0; 2];
        SUP_LIST[0] = fmt.as_ptr() as u32;
        SUP_LIST[1] = fmt.len() as u32;
        w_u8(p, 0, 0);
        w_u32(p, 4, fmt.as_ptr() as u32);
        w_u32(p, 8, fmt.len() as u32);
        w_u32(p, 12, core::ptr::addr_of!(SUP_LIST) as u32);
        w_u32(p, 16, 1);
        w_u8(p, 20, 1); // is_container = true
        w_u8(p, 25, 1); // supports_reveal_resolve = true
        p
    }
}

/// `probe: func(info: probe-info) -> result<probe-result, plugin-error>`
/// `probe-info` has >16 flat params? Let's check: head(2)+tail(3)+fn(3)+ext(3)+mime(3)+total_len(2)=16 flat params!
#[unsafe(export_name = "ads:plugin/extractor@1.2.0#probe")]
pub extern "C" fn probe(
    _head_ptr: u32, _head_len: u32,
    _has_tail: u32, _tail_ptr: u32, _tail_len: u32,
    _has_fn: u32, _fn_ptr: u32, _fn_len: u32,
    _has_ext: u32, _ext_ptr: u32, _ext_len: u32,
    _has_mime: u32, _mime_ptr: u32, _mime_len: u32,
    _has_total: u32, _total: u64,
) -> *mut u8 {
    unsafe {
        let p = ret_ptr();
        w_u8(p, 0, 0); // Ok
        w_u8(p, 4, 1); // supported = true
        w_u8(p, 5, 90); // confidence = 90
        p
    }
}

/// `open-stream: func(source-id: u64, ctx: extract-context) -> result<u64, plugin-error>`
/// Total flat params > 16 -> ALL params passed indirectly via single `params_ptr` (`[I32] -> [I32]`):
/// offset 0..8: `source-id: u64`, offset 8..20: `ctx.file-name: option<string> (has, ptr, len)`.
#[unsafe(export_name = "ads:plugin/extractor@1.2.0#open-stream")]
pub extern "C" fn open_stream(params_ptr: *const u32) -> *mut u8 {
    let has_fn = unsafe { *params_ptr.add(2) };
    let mut mode = 0u32;
    if has_fn != 0 {
        let fn_ptr = unsafe { *params_ptr.add(3) } as *const u8;
        let fn_len = unsafe { *params_ptr.add(4) } as usize;
        let name = unsafe { slice::from_raw_parts(fn_ptr, fn_len) };
        if name == b"hang" {
            mode = 1;
        } else if name == b"oom" {
            mode = 2;
        } else if name == b"dup_child" {
            mode = 3;
        }
    }
    MODE.store(mode, Ordering::Relaxed);
    STEP.store(0, Ordering::Relaxed);
    unsafe {
        let p = ret_ptr();
        w_u8(p, 0, 0); // Ok
        w_u64(p, 8, 1); // handle = 1
        p
    }
}

#[unsafe(export_name = "ads:plugin/extractor@1.2.0#next-chunk")]
pub extern "C" fn next_chunk(_handle: u64, _max_bytes: u32) -> *mut u8 {
    unsafe {
        let p = ret_ptr();
        w_u8(p, 0, 0); // Ok
        w_u8(p, 4, 0); // None (EOF)
        p
    }
}

/// `next-event: func(handle: u64, max-bytes: u32) -> result<option<extractor-event>, plugin-error>`
#[unsafe(export_name = "ads:plugin/extractor@1.2.0#next-event")]
pub extern "C" fn next_event(_handle: u64, _max_bytes: u32) -> *mut u8 {
    let mode = MODE.load(Ordering::Relaxed);
    if mode == 1 {
        loop {
            core::hint::spin_loop();
        }
    }
    if mode == 2 {
        let res = core::arch::wasm32::memory_grow(0, 512);
        if res == usize::MAX {
            core::arch::wasm32::unreachable();
        }
    }

    let step = STEP.fetch_add(1, Ordering::Relaxed);
    let effective_step = if mode == 3 && step < 2 { 1 } else { step };
    unsafe {
        let p = ret_ptr();
        // Result<Option<ExtractorEvent>, PluginError>:
        // [0]: result disc (0 = Ok)
        // [8]: option disc (0 = None, 1 = Some)  <-- align 8 because ExtractorEvent has u64 fields!
        // [16]: ExtractorEvent disc
        // [24]: ExtractorEvent payload (align 8)
        w_u8(p, 0, 0); // Ok
        match effective_step {
            0 => {
                // Some(chunk(chunk-data { data, base-offset: Some(0), encoding: Some("utf-8"), offset-map: None }))
                let txt = b"wasm-extracted-text";
                let enc = b"utf-8";
                w_u8(p, 8, 1); // Some
                w_u8(p, 16, 0); // chunk = 0
                let pay = p.add(24);
                // chunk-data layout:
                // 0..8: data (ptr, len)
                // 8..24: base-offset: option<u64> (tag at 8, val at 16)
                // 24..36: encoding: option<string> (tag at 24, ptr at 28, len at 32)
                // 40..: offset-map: option<offset-map> (tag at 40 = 0 None)
                w_u32(pay, 0, txt.as_ptr() as u32);
                w_u32(pay, 4, txt.len() as u32);
                w_u8(pay, 8, 1);
                w_u64(pay, 16, 0);
                w_u8(pay, 24, 1);
                w_u32(pay, 28, enc.as_ptr() as u32);
                w_u32(pay, 32, enc.len() as u32);
                w_u8(pay, 40, 0);
            }
            1 => {
                // Some(child-open(child-open-event { child-id: 1, meta: child-stream-meta }))
                let entry = b"inner.txt";
                let mime = b"text/plain";
                w_u8(p, 8, 1); // Some
                w_u8(p, 16, 3); // child-open = 3
                let pay = p.add(24);
                // child-open-event:
                // 0..8: child-id: u64
                // 8..: meta: child-stream-meta:
                //   0..8 (abs 8): entry-path (ptr, len)
                //   8..24 (abs 16): known-len: option<u64> (tag=1 at 16, val=16 at 24)
                //   24.. (abs 32): locator: locator-segment-dto (align 8, tag=1 archive-entry at 32, str ptr at 40, len at 44; size of locator-segment-dto!)
                w_u64(pay, 0, 1);
                w_u32(pay, 8, entry.as_ptr() as u32);
                w_u32(pay, 12, entry.len() as u32);
                w_u8(pay, 16, 1);
                w_u64(pay, 24, 16);
                // locator: archive-entry("inner.txt")
                w_u8(pay, 32, 1); // archive-entry = 1
                w_u32(pay, 40, entry.as_ptr() as u32);
                w_u32(pay, 44, entry.len() as u32);
                // Note: db-record-dto size is:
                // schema(option<string>: 12), table(8), row-locator(8), column(8), byte-range(option<(u64,u64)>: 24, align 8) ->
                // 0..12 schema, 12..20 table, 20..28 row_locator, 28..36 column, 40..64 byte_range -> size 64, align 8!
                // So locator-segment-dto = 8 (disc+pad) + 64 = 72 bytes -> ends at 32 + 72 = 104!
                // mime-hint: option<string> at 104: (tag=1 at 104, ptr at 108, len at 112)
                w_u8(pay, 104, 1);
                w_u32(pay, 108, mime.as_ptr() as u32);
                w_u32(pay, 112, mime.len() as u32);
            }
            2 => {
                // Some(child-chunk(child-chunk-event { child-id: 1, data: b"wasm-child-bytes" }))
                let data = b"wasm-child-bytes";
                w_u8(p, 8, 1); // Some
                w_u8(p, 16, 4); // child-chunk = 4
                let pay = p.add(24);
                w_u64(pay, 0, 1);
                w_u32(pay, 8, data.as_ptr() as u32);
                w_u32(pay, 12, data.len() as u32);
            }
            3 => {
                // Some(child-finish(1))
                w_u8(p, 8, 1); // Some
                w_u8(p, 16, 5); // child-finish = 5
                let pay = p.add(24);
                w_u64(pay, 0, 1);
            }
            4 => {
                // Some(completed(extract-outcome { estimated: false, encoding: Some("utf-8"), detected-format: Some("wasmfmt") }))
                let enc = b"utf-8";
                let fmt = b"wasmfmt";
                w_u8(p, 8, 1); // Some
                w_u8(p, 16, 9); // completed = 9
                let pay = p.add(24);
                // extract-outcome:
                // 0: estimated (u8)
                // 4..16: encoding: option<string> (tag at 4, ptr at 8, len at 12)
                // 16..28: detected-format: option<string> (tag at 16, ptr at 20, len at 24)
                w_u8(pay, 0, 0);
                w_u8(pay, 4, 1);
                w_u32(pay, 8, enc.as_ptr() as u32);
                w_u32(pay, 12, enc.len() as u32);
                w_u8(pay, 16, 1);
                w_u32(pay, 20, fmt.as_ptr() as u32);
                w_u32(pay, 24, fmt.len() as u32);
            }
            _ => {
                // None (EOF)
                w_u8(p, 8, 0);
            }
        }
        p
    }
}

#[unsafe(export_name = "ads:plugin/extractor@1.2.0#close-stream")]
pub extern "C" fn close_stream(_handle: u64) {}

#[unsafe(export_name = "ads:plugin/extractor@1.2.0#resolve-locator-text")]
pub extern "C" fn resolve_locator_text(_source_id: u64, _seg_ptr: u32, _seg_len: u32) -> *mut u8 {
    unsafe {
        let p = ret_ptr();
        w_u8(p, 0, 0); // Ok
        w_u8(p, 4, 0); // None
        p
    }
}

#[unsafe(export_name = "ads:plugin/extractor@1.2.0#resolve-archive-entry")]
pub extern "C" fn resolve_archive_entry(_source_id: u64, _path_ptr: u32, _path_len: u32) -> *mut u8 {
    unsafe {
        let p = ret_ptr();
        w_u8(p, 0, 0); // Ok
        w_u8(p, 8, 0); // None
        p
    }
}
"#;
