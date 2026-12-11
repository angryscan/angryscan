//! Per-thread best-effort scheduling hints for `MemoryProfile::Quiet` worker threads.

/// Applies a best-effort background scheduling hint strictly to the calling thread.
///
/// Never modifies process-wide priority and never yields in hot loops:
/// - **macOS:** `pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0) == 0`
/// - **Windows:** `SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) != 0`
/// - **Linux:** `sched_setscheduler(0, SCHED_BATCH, &param)` and per-TID `setpriority(PRIO_PROCESS, 0, 10)`
///   (returns `true` if either hint succeeds, `false` on `EPERM`/`ENOSYS` without panicking)
/// - **Other platforms:** returns `false`.
#[must_use]
pub fn apply_quiet_worker_thread_hint() -> bool {
    #[cfg(target_os = "macos")]
    {
        apply_macos_hint()
    }

    #[cfg(windows)]
    {
        apply_windows_hint()
    }

    #[cfg(target_os = "linux")]
    {
        apply_linux_hint()
    }

    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    {
        false
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn apply_macos_hint() -> bool {
    // SAFETY: `pthread_set_qos_class_self_np` applies `QOS_CLASS_UTILITY` only to the
    // calling thread and takes plain value arguments with no borrowed pointers.
    unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0) == 0 }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn apply_windows_hint() -> bool {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
    };

    // SAFETY: `GetCurrentThread()` returns a pseudo-handle valid for the calling thread,
    // and `SetThreadPriority` adjusts only the calling thread's scheduling priority.
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) != 0 }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn apply_linux_hint() -> bool {
    // SAFETY: `libc::sched_param` is a plain C POD struct; zero-initialization sets
    // `sched_priority = 0` (required for `SCHED_BATCH`) and zeroes any musl padding/reserved fields.
    let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
    param.sched_priority = 0;
    // SAFETY: `pid == 0` targets only the calling thread (`TID`), and `&raw const param`
    // points to an initialized `libc::sched_param` valid for the duration of the syscall.
    let sched_ok = unsafe { libc::sched_setscheduler(0, libc::SCHED_BATCH, &raw const param) } == 0;
    // SAFETY: On Linux NPTL, `setpriority(PRIO_PROCESS, 0, 10)` adjusts only the calling
    // thread (`TID`), never the whole process; `EPERM`/`ENOSYS` failures are ignored.
    let prio_ok = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) } == 0;
    sched_ok || prio_ok
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::thread;

    use super::apply_quiet_worker_thread_hint;

    #[allow(unsafe_code)]
    fn current_thread_policy_and_nice() -> (libc::c_int, libc::c_int) {
        // SAFETY: `pid == 0` and `who == 0` read only the calling thread's scheduling policy and nice value.
        unsafe {
            (
                libc::sched_getscheduler(0),
                libc::getpriority(libc::PRIO_PROCESS, 0),
            )
        }
    }

    #[test]
    fn worker_thread_hint_does_not_alter_caller_thread_priority_or_policy() {
        let before = current_thread_policy_and_nice();

        let worker = thread::spawn(|| {
            let applied = apply_quiet_worker_thread_hint();
            let after_worker = current_thread_policy_and_nice();
            (applied, after_worker)
        });

        let (applied, after_worker) = worker.join().unwrap();
        let after = current_thread_policy_and_nice();

        assert_eq!(before, after);
        if applied {
            assert!(after_worker.0 == libc::SCHED_BATCH || after_worker.1 == 10);
        }
    }
}
