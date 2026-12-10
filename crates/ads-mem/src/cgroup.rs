//! `cgroup v2` memory limit detection and system RAM/core discovery.

use std::ffi::OsStr;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Component, Path};

/// Default procfs cgroup membership path on Linux.
pub const DEFAULT_PROC_CGROUP_PATH: &str = "/proc/self/cgroup";

/// Default sysfs cgroup v2 unified hierarchy root on Linux.
pub const DEFAULT_CGROUP_FS_ROOT: &str = "/sys/fs/cgroup";

/// Detects the effective `cgroup v2` `memory.max` ceiling from default Linux paths.
///
/// Returns `None` if cgroup v2 is absent or all ancestors report `"max"`.
#[must_use]
pub fn detect_cgroup_v2_memory_max() -> Option<u64> {
    read_cgroup_v2_memory_max(
        Path::new(DEFAULT_PROC_CGROUP_PATH),
        Path::new(DEFAULT_CGROUP_FS_ROOT),
    )
}

/// Reads the minimum numeric `memory.max` along the `cgroup v2` ancestor chain.
///
/// Parses the unified `0::<rel_path>` entry from `proc_cgroup_path`, then walks from
/// `<cgroup_fs_root>/<rel_path>/memory.max` up to `<cgroup_fs_root>/memory.max`,
/// ignoring `"max"` or missing files and returning the minimum `u64` value found.
#[must_use]
pub fn read_cgroup_v2_memory_max(proc_cgroup_path: &Path, cgroup_fs_root: &Path) -> Option<u64> {
    let contents = fs::read_to_string(proc_cgroup_path).ok()?;
    let rel_path = contents.lines().find_map(|line| line.strip_prefix("0::"))?;

    let mut segments: Vec<&OsStr> = Vec::new();
    for component in Path::new(rel_path.trim()).components() {
        match component {
            Component::Normal(seg) => segments.push(seg),
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }

    let mut min_limit: Option<u64> = None;
    for depth in (0..=segments.len()).rev() {
        let mut dir = cgroup_fs_root.to_path_buf();
        for seg in &segments[..depth] {
            dir.push(seg);
        }
        if let Some(limit) = read_memory_max_file(&dir.join("memory.max")) {
            min_limit = Some(min_limit.map_or(limit, |cur| cur.min(limit)));
        }
    }

    min_limit
}

fn read_memory_max_file(path: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Attempts to detect total host physical RAM in bytes.
///
/// Uses `/proc/meminfo` (`MemTotal:`) on Linux, `GlobalMemoryStatusEx` on Windows,
/// and `sysctlbyname("hw.memsize")` on macOS. Returns `None` if detection fails,
/// reports zero, or the current platform is unsupported.
#[must_use]
pub fn detect_host_ram_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
        parse_proc_meminfo_total_bytes(&meminfo)
    }

    #[cfg(windows)]
    {
        detect_windows_ram_bytes()
    }

    #[cfg(target_os = "macos")]
    {
        detect_macos_ram_bytes()
    }

    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_meminfo_total_bytes(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb_str = rest.split_whitespace().next()?;
            let kb = kb_str.parse::<u64>().ok()?;
            return kb.checked_mul(1024).filter(|&bytes| bytes > 0);
        }
    }
    None
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn detect_windows_ram_bytes() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut status = MEMORYSTATUSEX {
        dwLength: u32::try_from(size_of::<MEMORYSTATUSEX>()).ok()?,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: `status` is a valid `MEMORYSTATUSEX` initialized with `dwLength = size_of::<MEMORYSTATUSEX>()`,
    // and `&raw mut status` points to writable stack memory for the duration of the Win32 call.
    let ok = unsafe { GlobalMemoryStatusEx(&raw mut status) };
    (ok != 0 && status.ullTotalPhys > 0).then_some(status.ullTotalPhys)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn detect_macos_ram_bytes() -> Option<u64> {
    use std::ptr;

    let mut memsize: u64 = 0;
    let mut size: libc::size_t = size_of::<u64>();
    let name = b"hw.memsize\0";
    // SAFETY: `name` is a static NUL-terminated `"hw.memsize"` C string, `&raw mut memsize` points to
    // a writable `u64` of `size_of::<u64>()` bytes, `&raw mut size` points to a valid `size_t`
    // initialized to `size_of::<u64>()`, and `newp`/`newlen` are null/`0` for a read-only query.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast::<libc::c_char>(),
            (&raw mut memsize).cast::<libc::c_void>(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && size == size_of::<u64>() && memsize > 0).then_some(memsize)
}

/// Returns the number of available logical CPU cores, falling back to `1`.
#[must_use]
pub fn detect_cpu_cores() -> usize {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::parse_proc_meminfo_total_bytes;

    #[test]
    fn meminfo_parsing_rejects_zero_and_overflow_and_parses_valid() {
        assert_eq!(
            parse_proc_meminfo_total_bytes("MemTotal:       16384 kB\nMemFree: 1024 kB\n"),
            Some(16_384 * 1024)
        );
        assert_eq!(
            parse_proc_meminfo_total_bytes("MemTotal:        0 kB\n"),
            None
        );
        assert_eq!(
            parse_proc_meminfo_total_bytes("MemTotal: 18446744073709551615 kB\n"),
            None
        );
        assert_eq!(parse_proc_meminfo_total_bytes("MemFree: 1024 kB\n"), None);
    }
}
