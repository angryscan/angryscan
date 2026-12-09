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

/// Attempts to detect total host physical RAM in bytes from `/proc/meminfo`.
#[must_use]
pub fn detect_host_ram_bytes() -> Option<u64> {
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb_str = rest.split_whitespace().next()?;
            let kb = kb_str.parse::<u64>().ok()?;
            return kb.checked_mul(1024);
        }
    }
    None
}

/// Returns the number of available logical CPU cores, falling back to `1`.
#[must_use]
pub fn detect_cpu_cores() -> usize {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get)
}
