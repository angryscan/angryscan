//! OS-level process containment applied to `ads-plugin-host` workers before loading plugin code.

use std::io;

/// Applies child-side containment inside `ads-plugin-host` before calling `dlopen`/`LoadLibrary`.
///
/// - **Linux**: `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG(SIGKILL)` (with `getppid()` race check),
///   optional `setrlimit(RLIMIT_AS)`, and optional `setrlimit(RLIMIT_CPU)`.
/// - **macOS**: optional `setrlimit(RLIMIT_DATA)` and optional `setrlimit(RLIMIT_CPU)`.
/// - **Windows**: containment is enforced by the parent via a Job Object (`KILL_ON_JOB_CLOSE` +
///   optional `ProcessMemoryLimit`).
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn apply_child_containment(
    expected_ppid: Option<u32>,
    memory_limit_bytes: Option<u64>,
) -> io::Result<()> {
    apply_child_containment_with_limits(expected_ppid, memory_limit_bytes, None)
}

/// Applies child-side containment with optional `RLIMIT_AS` and `RLIMIT_CPU` limits on Linux.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn apply_child_containment_with_limits(
    expected_ppid: Option<u32>,
    memory_limit_bytes: Option<u64>,
    cpu_limit_secs: Option<u64>,
) -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is a process-local syscall with no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)` delivers SIGKILL if parent dies.
    let rc = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // Close the race window where the parent already exited before `PR_SET_PDEATHSIG` ran.
    if let Some(ppid) = expected_ppid {
        // SAFETY: `getppid()` is always safe.
        let current_ppid = u32::try_from(unsafe { libc::getppid() }).unwrap_or(0);
        if current_ppid != ppid {
            std::process::exit(1);
        }
    }

    if let Some(limit) = memory_limit_bytes {
        let rlim = libc::rlimit {
            rlim_cur: limit,
            rlim_max: limit,
        };
        // SAFETY: `rlim` is a valid stack-allocated `libc::rlimit`.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_AS, &raw const rlim) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    if let Some(secs) = cpu_limit_secs {
        let rlim = libc::rlimit {
            rlim_cur: secs,
            rlim_max: secs,
        };
        // SAFETY: `rlim` is a valid stack-allocated `libc::rlimit`.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CPU, &raw const rlim) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Applies child-side `RLIMIT_DATA` containment on macOS.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn apply_child_containment(
    expected_ppid: Option<u32>,
    memory_limit_bytes: Option<u64>,
) -> io::Result<()> {
    apply_child_containment_with_limits(expected_ppid, memory_limit_bytes, None)
}

/// Applies child-side `RLIMIT_DATA` and optional `RLIMIT_CPU` containment on macOS.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn apply_child_containment_with_limits(
    _expected_ppid: Option<u32>,
    memory_limit_bytes: Option<u64>,
    cpu_limit_secs: Option<u64>,
) -> io::Result<()> {
    if let Some(limit) = memory_limit_bytes {
        let rlim = libc::rlimit {
            rlim_cur: limit,
            rlim_max: limit,
        };
        // SAFETY: `rlim` is a valid stack-allocated `libc::rlimit`.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_DATA, &raw const rlim) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if let Some(secs) = cpu_limit_secs {
        let rlim = libc::rlimit {
            rlim_cur: secs,
            rlim_max: secs,
        };
        // SAFETY: `rlim` is a valid stack-allocated `libc::rlimit`.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CPU, &raw const rlim) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// No-op on Windows (containment is applied via parent-side Job Object).
#[cfg(windows)]
pub fn apply_child_containment(
    _expected_ppid: Option<u32>,
    _memory_limit_bytes: Option<u64>,
) -> io::Result<()> {
    Ok(())
}

/// No-op on Windows (containment is applied via parent-side Job Object).
#[cfg(windows)]
pub fn apply_child_containment_with_limits(
    _expected_ppid: Option<u32>,
    _memory_limit_bytes: Option<u64>,
    _cpu_limit_secs: Option<u64>,
) -> io::Result<()> {
    Ok(())
}

/// Parent-side Windows Job Object handle enforcing `KILL_ON_JOB_CLOSE` and optional memory cap.
#[cfg(windows)]
pub struct WindowsJobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: `WindowsJobGuard` has exclusive ownership of its Windows Job Object handle,
// which is not thread-affine and is only closed once in `Drop`.
#[cfg(windows)]
#[allow(unsafe_code)]
unsafe impl Send for WindowsJobGuard {}

#[cfg(windows)]
impl std::fmt::Debug for WindowsJobGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsJobGuard").finish_non_exhaustive()
    }
}

#[cfg(windows)]
impl WindowsJobGuard {
    #[allow(unsafe_code)]
    pub fn assign_child(
        child_process_handle: std::os::windows::io::RawHandle,
        memory_limit_bytes: Option<u64>,
    ) -> io::Result<Self> {
        use std::mem::{size_of, zeroed};
        use std::ptr;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };

        // SAFETY: Creating an anonymous Job Object.
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Zero-initializing C struct.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(limit) = memory_limit_bytes {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = usize::try_from(limit).unwrap_or(usize::MAX);
        }
        #[allow(clippy::cast_possible_truncation)]
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(job) };
            return Err(err);
        }
        // SAFETY: Assigning spawned child process handle to our Job Object.
        let ok = unsafe { AssignProcessToJobObject(job, child_process_handle.cast()) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(job) };
            return Err(err);
        }
        Ok(Self { handle: job })
    }
}

#[cfg(windows)]
impl Drop for WindowsJobGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Closing Job Object handle owned exclusively by `self`.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}
