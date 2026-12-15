//! Safe wrappers over `ads_host_api_v1_t` (`HostAllocator`, `HostBuffer`, `HostLogger`).

use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::slice;

use ads_plugin::native_abi::{ADS_ABI_V1, AdsHostApiV1};

#[allow(clippy::cast_possible_truncation)]
const HOST_API_MIN_STRUCT_SIZE: u32 = size_of::<AdsHostApiV1>() as u32;

const fn is_valid_host_table(host: &AdsHostApiV1) -> bool {
    host.abi_version == ADS_ABI_V1 && host.struct_size >= HOST_API_MIN_STRUCT_SIZE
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

/// Safe borrowed host context exposing optional [`HostAllocator`] and [`HostLogger`] views.
#[derive(Clone, Copy)]
pub struct HostContext<'a> {
    host: Option<&'a AdsHostApiV1>,
}

impl fmt::Debug for HostContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostContext")
            .field("has_host", &self.host.is_some())
            .finish()
    }
}

impl<'a> HostContext<'a> {
    /// Creates an empty [`HostContext`] with no host callbacks.
    #[must_use]
    pub const fn empty() -> Self {
        Self { host: None }
    }

    /// Creates a [`HostContext`] from a borrowed [`AdsHostApiV1`] table if `abi_version` and
    /// `struct_size` are valid.
    ///
    /// # Safety
    ///
    /// `host.host_ctx` and all non-null callback pointers (`alloc`, `free`, `log`) MUST remain
    /// valid and thread-compatible for the entire lifetime `'a`.
    #[must_use]
    #[allow(unsafe_code)]
    pub const unsafe fn new(host: &'a AdsHostApiV1) -> Option<Self> {
        if !is_valid_host_table(host) {
            return None;
        }
        Some(Self { host: Some(host) })
    }

    /// Creates a [`HostContext`] from a raw `ads_host_api_v1_t` pointer.
    ///
    /// # Safety
    ///
    /// If `host` is non-null, at least its header (`abi_version` and `struct_size`) MUST be
    /// readable, and if `struct_size >= size_of::<AdsHostApiV1>()`, the entire [`AdsHostApiV1`]
    /// along with `host_ctx` and all callback pointers MUST remain valid for lifetime `'a`.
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
        if abi_version != ADS_ABI_V1 || struct_size < HOST_API_MIN_STRUCT_SIZE {
            return Self::empty();
        }
        // SAFETY: `struct_size >= HOST_API_MIN_STRUCT_SIZE` was verified above and caller
        // guarantees `host` and its callbacks remain valid for `'a`.
        Self {
            host: Some(unsafe { &*host }),
        }
    }

    /// Returns a [`HostAllocator`] if the host provided valid `alloc` and `free` callbacks.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn allocator(&self) -> Option<HostAllocator<'a>> {
        // SAFETY: `self.host` was validated in `HostContext::new` or `HostContext::from_raw`.
        self.host.and_then(|h| unsafe { HostAllocator::new(h) })
    }

    /// Returns a [`HostLogger`] if the host provided a valid `log` callback.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn logger(&self) -> Option<HostLogger<'a>> {
        // SAFETY: `self.host` was validated in `HostContext::new` or `HostContext::from_raw`.
        self.host.and_then(|h| unsafe { HostLogger::new(h) })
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

    /// Returns the underlying raw [`AdsHostApiV1`] table if present and valid.
    #[must_use]
    pub const fn as_raw(&self) -> Option<&'a AdsHostApiV1> {
        self.host
    }
}

/// Safe wrapper over `ads_host_api_v1_t.alloc` and `ads_host_api_v1_t.free`.
///
/// Allocations are returned as [`HostBuffer`] RAII guards that automatically return memory and
/// `MemoryGovernor` quota to the host on [`Drop`].
#[derive(Clone, Copy)]
pub struct HostAllocator<'a> {
    host: &'a AdsHostApiV1,
    alloc_fn: unsafe extern "C" fn(host_ctx: *mut c_void, size: usize, align: usize) -> *mut c_void,
    free_fn:
        unsafe extern "C" fn(host_ctx: *mut c_void, ptr: *mut c_void, size: usize, align: usize),
}

impl fmt::Debug for HostAllocator<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostAllocator")
            .field("abi_version", &self.host.abi_version)
            .field("struct_size", &self.host.struct_size)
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
            host,
            alloc_fn,
            free_fn,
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
        // SAFETY: `self.host.host_ctx` and `self.alloc_fn` are valid for `'a` per `AdsHostApiV1` contract.
        let raw_ptr = unsafe { (self.alloc_fn)(self.host.host_ctx, size, align) };
        let non_null = NonNull::new(raw_ptr.cast::<u8>())?;
        if ((non_null.as_ptr() as usize) & (align - 1)) != 0 {
            // SAFETY: `raw_ptr` was returned by `self.alloc_fn` with `(size, align)`.
            unsafe {
                (self.free_fn)(self.host.host_ctx, raw_ptr, size, align);
            }
            return None;
        }
        // Zero-initialize so reading `HostBuffer` bytes is always defined even for non-zeroing C hosts.
        // SAFETY: `non_null` points to `size` freshly allocated writable bytes.
        unsafe {
            ptr::write_bytes(non_null.as_ptr(), 0, size);
        }
        Some(HostBuffer {
            host_ctx: self.host.host_ctx,
            free_fn: self.free_fn,
            ptr: non_null,
            len: size,
            align,
            _marker: std::marker::PhantomData,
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
    host: &'a AdsHostApiV1,
    log_fn: unsafe extern "C" fn(host_ctx: *mut c_void, level: u32, msg: *const u8, len: usize),
}

impl fmt::Debug for HostLogger<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostLogger")
            .field("abi_version", &self.host.abi_version)
            .field("struct_size", &self.host.struct_size)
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
        Some(Self { host, log_fn })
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
            (self.log_fn)(self.host.host_ctx, level, msg.as_ptr(), msg.len());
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
