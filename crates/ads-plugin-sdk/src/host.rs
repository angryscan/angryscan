//! Safe wrappers over `ads_host_api_v1_t` (`HostAllocator`, `HostBuffer`, `HostLogger`).

use std::ffi::c_void;
use std::fmt;
use std::marker::PhantomData;
use std::mem::{MaybeUninit, size_of};
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::slice;
use std::str;

use ads_plugin::native_abi::{
    ADS_ABI_V1, ADS_HOST_API_MIN_V1_1_STRUCT_SIZE, ADS_HOST_API_V1_2_STRUCT_SIZE, AdsHostApiV1,
};

const fn is_valid_host_table(host: &AdsHostApiV1) -> bool {
    host.abi_version == ADS_ABI_V1 && host.struct_size >= ADS_HOST_API_MIN_V1_1_STRUCT_SIZE
}

/// Log severity levels passed to [`HostLogger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum LogLevel {
    /// Fatal or non-fatal error message (`0`).
    Error = 0,
    /// Warning message (`1`).
    Warn = 1,
    /// Informational message (`2`).
    Info = 2,
    /// Verbose diagnostic message (`3`).
    Debug = 3,
}

impl LogLevel {
    /// Returns the numeric `u32` level forwarded to `ads_host_api_v1_t.log`.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Safe borrowed host context exposing optional [`HostAllocator`], [`HostLogger`], and v1.2
/// `module_dir` views.
#[derive(Clone, Copy)]
pub struct HostContext<'a> {
    host: Option<AdsHostApiV1>,
    module_dir: Option<&'a str>,
    _marker: PhantomData<&'a AdsHostApiV1>,
}

impl fmt::Debug for HostContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostContext")
            .field("has_host", &self.host.is_some())
            .field("module_dir", &self.module_dir)
            .finish()
    }
}

impl<'a> HostContext<'a> {
    /// Creates an empty [`HostContext`] with no host callbacks.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            host: None,
            module_dir: None,
            _marker: PhantomData,
        }
    }

    /// Creates a [`HostContext`] from a borrowed [`AdsHostApiV1`] table if `abi_version` and
    /// `struct_size` are valid (`>= ADS_HOST_API_MIN_V1_1_STRUCT_SIZE`).
    ///
    /// # Safety
    ///
    /// `host.host_ctx`, `host.module_dir_utf8` (when `struct_size >= ADS_HOST_API_V1_2_STRUCT_SIZE`),
    /// and all non-null callback pointers (`alloc`, `free`, `log`) MUST remain valid and
    /// thread-compatible for the entire lifetime `'a`.
    #[must_use]
    #[allow(unsafe_code)]
    pub unsafe fn new(host: &'a AdsHostApiV1) -> Option<Self> {
        if !is_valid_host_table(host) {
            return None;
        }
        let mut copied = *host;
        let module_dir = if copied.struct_size >= ADS_HOST_API_V1_2_STRUCT_SIZE {
            // SAFETY: Caller guarantees `module_dir_utf8`/`module_dir_len` validity for `'a`.
            unsafe { read_module_dir(copied.module_dir_utf8, copied.module_dir_len) }
        } else {
            copied.module_dir_utf8 = ptr::null();
            copied.module_dir_len = 0;
            None
        };
        Some(Self {
            host: Some(copied),
            module_dir,
            _marker: PhantomData,
        })
    }

    /// Creates a [`HostContext`] from a raw `ads_host_api_v1_t` pointer, supporting both v1.1 and
    /// v1.2 hosts without reading past `struct_size`.
    ///
    /// # Safety
    ///
    /// If `host` is non-null, at least its header (`abi_version` and `struct_size`) MUST be
    /// readable, and if `struct_size >= ADS_HOST_API_MIN_V1_1_STRUCT_SIZE`, at least
    /// `min(struct_size, size_of::<AdsHostApiV1>())` bytes of `host` along with `host_ctx`,
    /// `module_dir_utf8` (when v1.2), and all callback pointers MUST remain valid for `'a`.
    #[allow(unsafe_code)]
    pub(crate) unsafe fn from_raw(host: *const AdsHostApiV1) -> Self {
        if host.is_null() {
            return Self::empty();
        }
        // SAFETY: Caller guarantees the 8-byte `(abi_version, struct_size)` prefix is readable.
        let (abi_version, struct_size) = unsafe {
            (
                ptr::read_unaligned(&raw const (*host).abi_version),
                ptr::read_unaligned(&raw const (*host).struct_size),
            )
        };
        if abi_version != ADS_ABI_V1 || struct_size < ADS_HOST_API_MIN_V1_1_STRUCT_SIZE {
            return Self::empty();
        }

        let mut copied = MaybeUninit::<AdsHostApiV1>::zeroed();
        // Never copy a partial v1.2 tail (`v1.1 < struct_size < v1.2`), which would leave
        // a torn `module_dir_utf8` pointer exposed via `HostContext::as_raw()`.
        let copy_bytes = if struct_size >= ADS_HOST_API_V1_2_STRUCT_SIZE {
            size_of::<AdsHostApiV1>()
        } else {
            ADS_HOST_API_MIN_V1_1_STRUCT_SIZE as usize
        };
        // SAFETY: `struct_size >= ADS_HOST_API_MIN_V1_1_STRUCT_SIZE` was verified above and
        // `copy_bytes <= size_of::<AdsHostApiV1>()`, leaving any absent v1.2 tail zeroed.
        let copied = unsafe {
            ptr::copy_nonoverlapping(
                host.cast::<u8>(),
                copied.as_mut_ptr().cast::<u8>(),
                copy_bytes,
            );
            copied.assume_init()
        };

        let module_dir = if struct_size >= ADS_HOST_API_V1_2_STRUCT_SIZE {
            // SAFETY: `struct_size >= ADS_HOST_API_V1_2_STRUCT_SIZE` guarantees `module_dir_*`
            // fields were populated by the host and stay valid for `'a`.
            unsafe { read_module_dir(copied.module_dir_utf8, copied.module_dir_len) }
        } else {
            None
        };

        Self {
            host: Some(copied),
            module_dir,
            _marker: PhantomData,
        }
    }

    /// Returns the v1.2 module directory path (`<plugins_modules_dir>/<id>/`), or `None` on v1.1 hosts.
    #[must_use]
    pub const fn module_dir(&self) -> Option<&'a str> {
        self.module_dir
    }

    /// Returns a [`HostAllocator`] if the host provided valid `alloc` and `free` callbacks.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn allocator(&self) -> Option<HostAllocator<'a>> {
        let h = self.host.as_ref()?;
        let alloc_fn = h.alloc?;
        let free_fn = h.free?;
        Some(HostAllocator {
            abi_version: h.abi_version,
            struct_size: h.struct_size,
            host_ctx: h.host_ctx,
            alloc_fn,
            free_fn,
            _marker: PhantomData,
        })
    }

    /// Returns a [`HostLogger`] if the host provided a valid `log` callback.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn logger(&self) -> Option<HostLogger<'a>> {
        let h = self.host.as_ref()?;
        let log_fn = h.log?;
        Some(HostLogger {
            abi_version: h.abi_version,
            struct_size: h.struct_size,
            host_ctx: h.host_ctx,
            log_fn,
            _marker: PhantomData,
        })
    }

    /// Convenience helper allocating an aligned buffer via [`HostAllocator`], returning `None` if
    /// unavailable or quota-exhausted.
    #[must_use]
    pub fn alloc(&self, size: usize, align: usize) -> Option<HostBuffer<'a>> {
        self.allocator()?.alloc(size, align)
    }

    /// Convenience helper emitting a log message via [`HostLogger`] if available.
    pub fn log(&self, level: LogLevel, msg: &str) {
        if let Some(logger) = self.logger() {
            logger.log(level, msg);
        }
    }

    /// Returns a view of the validated [`AdsHostApiV1`] table if present and valid.
    #[must_use]
    pub const fn as_raw(&self) -> Option<&AdsHostApiV1> {
        self.host.as_ref()
    }
}

#[allow(unsafe_code)]
unsafe fn read_module_dir<'a>(
    ptr: *const std::ffi::c_char,
    len: usize,
) -> Option<&'a str> {
    if ptr.is_null() || len == 0 {
        return None;
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable UTF-8 for `'a`.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    str::from_utf8(bytes).ok()
}

/// Safe wrapper over `ads_host_api_v1_t.alloc` and `ads_host_api_v1_t.free`.
///
/// Allocations are returned as [`HostBuffer`] RAII guards that automatically return memory and
/// `MemoryGovernor` quota to the host on [`Drop`].
#[derive(Clone, Copy)]
pub struct HostAllocator<'a> {
    abi_version: u32,
    struct_size: u32,
    host_ctx: *mut c_void,
    alloc_fn: unsafe extern "C" fn(host_ctx: *mut c_void, size: usize, align: usize) -> *mut c_void,
    free_fn:
        unsafe extern "C" fn(host_ctx: *mut c_void, ptr: *mut c_void, size: usize, align: usize),
    _marker: PhantomData<&'a AdsHostApiV1>,
}

impl fmt::Debug for HostAllocator<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostAllocator")
            .field("abi_version", &self.abi_version)
            .field("struct_size", &self.struct_size)
            .finish_non_exhaustive()
    }
}

impl<'a> HostAllocator<'a> {
    /// Creates a [`HostAllocator`] over `host` if `abi_version`, `struct_size`, `alloc`, and
    /// `free` are all valid.
    ///
    /// # Safety
    ///
    /// `host.host_ctx`, `host.alloc`, and `host.free` MUST form a valid host allocator pair
    /// remaining valid for the entire lifetime `'a`.
    #[must_use]
    #[allow(unsafe_code)]
    pub unsafe fn new(host: &'a AdsHostApiV1) -> Option<Self> {
        if !is_valid_host_table(host) {
            return None;
        }
        let alloc_fn = host.alloc?;
        let free_fn = host.free?;
        Some(Self {
            abi_version: host.abi_version,
            struct_size: host.struct_size,
            host_ctx: host.host_ctx,
            alloc_fn,
            free_fn,
            _marker: PhantomData,
        })
    }

    /// Allocates a zero-initialized buffer of `size` bytes aligned to `align` via the host
    /// allocator (`MemoryGovernor`-backed in `AdsHostApi`).
    ///
    /// Returns `None` if `size == 0`, `align` is not a power of two (or rejected by the host, e.g.
    /// `< 8` in `AdsHostApi`), or the host allocation/quota check returns `NULL`.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn alloc(&self, size: usize, align: usize) -> Option<HostBuffer<'a>> {
        if size == 0 || !align.is_power_of_two() || size > isize::MAX as usize {
            return None;
        }
        // SAFETY: `self.host_ctx` and `self.alloc_fn` are valid for `'a` per `AdsHostApiV1` contract.
        let raw_ptr = unsafe { (self.alloc_fn)(self.host_ctx, size, align) };
        let non_null = NonNull::new(raw_ptr.cast::<u8>())?;
        if ((non_null.as_ptr() as usize) & (align - 1)) != 0 {
            // SAFETY: `raw_ptr` was returned by `self.alloc_fn` with `(size, align)`.
            unsafe {
                (self.free_fn)(self.host_ctx, raw_ptr, size, align);
            }
            return None;
        }
        // Zero-initialize so reading `HostBuffer` bytes is always defined even for non-zeroing C hosts.
        // SAFETY: `non_null` points to `size` freshly allocated writable bytes.
        unsafe {
            ptr::write_bytes(non_null.as_ptr(), 0, size);
        }
        Some(HostBuffer {
            host_ctx: self.host_ctx,
            free_fn: self.free_fn,
            ptr: non_null,
            len: size,
            align,
            _marker: PhantomData,
        })
    }

    /// Allocates a zero-initialized buffer of `size` bytes with 8-byte alignment.
    #[must_use]
    pub fn alloc_bytes(&self, size: usize) -> Option<HostBuffer<'a>> {
        self.alloc(size, 8)
    }
}

/// RAII-managed host allocation backed by `ads_host_api_v1_t.alloc`/`free`.
pub struct HostBuffer<'a> {
    host_ctx: *mut c_void,
    free_fn:
        unsafe extern "C" fn(host_ctx: *mut c_void, ptr: *mut c_void, size: usize, align: usize),
    ptr: NonNull<u8>,
    len: usize,
    align: usize,
    _marker: std::marker::PhantomData<&'a AdsHostApiV1>,
}

impl fmt::Debug for HostBuffer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostBuffer")
            .field("len", &self.len)
            .field("align", &self.align)
            .finish_non_exhaustive()
    }
}

impl HostBuffer<'_> {
    /// Returns the byte length of the allocated buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer has length `0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the alignment requested for this buffer.
    #[must_use]
    pub const fn align(&self) -> usize {
        self.align
    }

    /// Returns the buffer contents as a shared byte slice.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `self.len` initialized bytes valid until `Drop`.
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Returns the buffer contents as a mutable byte slice.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to `self.len` uniquely owned initialized bytes valid until `Drop`.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Deref for HostBuffer<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for HostBuffer<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for HostBuffer<'_> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsMut<[u8]> for HostBuffer<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl Drop for HostBuffer<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `(self.len, self.align)` from the matching host.
        unsafe {
            (self.free_fn)(
                self.host_ctx,
                self.ptr.as_ptr().cast::<c_void>(),
                self.len,
                self.align,
            );
        }
    }
}

/// Safe wrapper over `ads_host_api_v1_t.log`.
#[derive(Clone, Copy)]
pub struct HostLogger<'a> {
    abi_version: u32,
    struct_size: u32,
    host_ctx: *mut c_void,
    log_fn: unsafe extern "C" fn(host_ctx: *mut c_void, level: u32, msg: *const u8, len: usize),
    _marker: PhantomData<&'a AdsHostApiV1>,
}

impl fmt::Debug for HostLogger<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostLogger")
            .field("abi_version", &self.abi_version)
            .field("struct_size", &self.struct_size)
            .finish_non_exhaustive()
    }
}

impl<'a> HostLogger<'a> {
    /// Creates a [`HostLogger`] over `host` if `abi_version`, `struct_size`, and `log` are valid.
    ///
    /// # Safety
    ///
    /// `host.host_ctx` and `host.log` MUST form a valid host logger callback pair remaining valid
    /// for the entire lifetime `'a`.
    #[must_use]
    #[allow(unsafe_code)]
    pub unsafe fn new(host: &'a AdsHostApiV1) -> Option<Self> {
        if !is_valid_host_table(host) {
            return None;
        }
        let log_fn = host.log?;
        Some(Self {
            abi_version: host.abi_version,
            struct_size: host.struct_size,
            host_ctx: host.host_ctx,
            log_fn,
            _marker: PhantomData,
        })
    }

    /// Emits a structured log message at `level`. Empty messages are ignored.
    pub fn log(&self, level: LogLevel, msg: &str) {
        self.log_raw(level.as_u32(), msg);
    }

    /// Emits a structured log message using a raw numeric `u32` log level.
    #[allow(unsafe_code)]
    pub fn log_raw(&self, level: u32, msg: &str) {
        if msg.is_empty() {
            return;
        }
        // SAFETY: `msg.as_ptr()` is valid for `msg.len()` bytes for the duration of this call.
        unsafe {
            (self.log_fn)(self.host_ctx, level, msg.as_ptr(), msg.len());
        }
    }

    /// Logs an error message (`LogLevel::Error`).
    pub fn error(&self, msg: &str) {
        self.log(LogLevel::Error, msg);
    }

    /// Logs a warning message (`LogLevel::Warn`).
    pub fn warn(&self, msg: &str) {
        self.log(LogLevel::Warn, msg);
    }

    /// Logs an informational message (`LogLevel::Info`).
    pub fn info(&self, msg: &str) {
        self.log(LogLevel::Info, msg);
    }

    /// Logs a debug message (`LogLevel::Debug`).
    pub fn debug(&self, msg: &str) {
        self.log(LogLevel::Debug, msg);
    }
}

#[cfg(test)]
mod tests {
    use core::mem::size_of;
    use core::ptr;

    use ads_plugin::native_abi::{
        ADS_ABI_V1, ADS_HOST_API_MIN_V1_1_STRUCT_SIZE, ADS_HOST_API_V1_2_STRUCT_SIZE, AdsHostApiV1,
    };

    use super::HostContext;

    #[test]
    fn host_context_from_raw_intermediate_size_zeroes_v12_tail() {
        let v11_end = ADS_HOST_API_MIN_V1_1_STRUCT_SIZE as usize;
        assert!(ADS_HOST_API_V1_2_STRUCT_SIZE as usize > v11_end + 4);
        let mut raw_host = AdsHostApiV1 {
            abi_version: ADS_ABI_V1,
            struct_size: ADS_HOST_API_MIN_V1_1_STRUCT_SIZE + 4,
            host_ctx: ptr::null_mut(),
            alloc: None,
            free: None,
            log: None,
            module_dir_utf8: ptr::null(),
            module_dir_len: 0,
        };
        #[allow(unsafe_code)]
        let raw_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                (&raw mut raw_host).cast::<u8>(),
                size_of::<AdsHostApiV1>(),
            )
        };
        raw_bytes[v11_end..v11_end + 4].fill(0xAA);

        #[allow(unsafe_code)]
        let ctx = unsafe { HostContext::from_raw(&raw const raw_host) };
        assert!(ctx.module_dir().is_none());
        let copied = ctx.as_raw().expect("host raw table should be preserved");
        assert!(
            copied.module_dir_utf8.is_null(),
            "partial v1.2 tail pointer must stay null, got {:?}",
            copied.module_dir_utf8
        );
    }
}
