//! Dual lock-free SPSC shared-memory ring transport carrying 24-byte CRC32C `ShmFrameCodec`
//! frames between the host and a single-threaded `ads-plugin-host` worker.
//!
//! - **Linux**: `memfd_create` + anonymous pipes (`poll` wait).
//! - **macOS**: unlinked `0700` file + anonymous pipes (`poll` wait).
//! - **Windows**: `CreateFileMappingW` with 128-bit CSPRNG name + `MapViewOfFile`.
//!
//! All consumed ring bytes and decoded frame payloads are zeroized via `zeroize` to prevent
//! PII residue in shared memory or heap buffers.

use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ads_plugin::{
    DecodedFrame, DecodedFrameRef, FrameStatus, IpcFault, SHM_FRAME_HEADER_LEN, ShmFrameCodec,
};
use zeroize::{Zeroize, Zeroizing};

use crate::oop::protocol::{RpcOp, encode_rpc_into};
use crate::types::CancelSignal;

/// Maximum retained capacity (`512 KiB`) for reusable zeroized IPC scratch buffers.
pub(crate) const SCRATCH_RETAIN_CAP_BYTES: usize = 512 * 1024;

/// Explicitly zeroizes `buf[..used]` BEFORE `.clear()`, and shrinks capacity back to
/// [`SCRATCH_RETAIN_CAP_BYTES`] if an oversized payload grew the scratch buffer past the cap.
#[inline]
pub(crate) fn scrub_and_reset_scratch(buf: &mut Zeroizing<Vec<u8>>) {
    let used = buf.len();
    if used > 0 {
        buf[..used].zeroize();
        buf.clear();
    }
    if buf.capacity() > SCRATCH_RETAIN_CAP_BYTES {
        buf.zeroize();
        buf.shrink_to(SCRATCH_RETAIN_CAP_BYTES);
    }
}

/// Capacity of each SPSC ring buffer (`8 MiB`, power of two, comfortably fits
/// `DEFAULT_MAX_FRAME_PAYLOAD_BYTES` = `4 MiB` + 24B SHM header and `1 MiB` Reveal JSON).
pub const SHM_RING_CAPACITY: usize = 8 * 1024 * 1024;
const SHM_LAYOUT_MAGIC: u64 = 0x4144_5352_494E_4731; // "ADSRING1"
const RING_CTRL_SIZE: usize = 64;
const SHM_HEADER_SIZE: usize = 64;
const H2C_CTRL_OFFSET: usize = SHM_HEADER_SIZE;
const H2C_DATA_OFFSET: usize = H2C_CTRL_OFFSET + RING_CTRL_SIZE;
const C2H_CTRL_OFFSET: usize = H2C_DATA_OFFSET + SHM_RING_CAPACITY;
const C2H_DATA_OFFSET: usize = C2H_CTRL_OFFSET + RING_CTRL_SIZE;
/// Total shared memory mapping size in bytes.
pub const SHM_TOTAL_BYTES: usize = C2H_DATA_OFFSET + SHM_RING_CAPACITY;

/// Cache-line-aligned SPSC ring control header stored in shared memory.
#[repr(C, align(64))]
struct RingControl {
    write_pos: AtomicU64,
    read_pos: AtomicU64,
    closed: AtomicU32,
    _pad: [u8; 44],
}

/// Shared memory header at offset 0.
#[repr(C, align(64))]
struct ShmHeader {
    magic: AtomicU64,
    ring_capacity: AtomicU64,
    call_cancelled: AtomicU32,
    _pad: [u8; 44],
}

const _: () = {
    assert!(std::mem::size_of::<ShmHeader>() == SHM_HEADER_SIZE);
    assert!(std::mem::align_of::<ShmHeader>() == 64);
    assert!(std::mem::size_of::<RingControl>() == RING_CTRL_SIZE);
    assert!(std::mem::align_of::<RingControl>() == 64);
};

/// Role of an endpoint attached to the dual SPSC shared-memory channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShmRole {
    /// Parent scanner host (`writes` H2C, `reads` C2H).
    Host,
    /// Child `ads-plugin-host` worker (`reads` H2C, `writes` C2H).
    Child,
}

/// Descriptors passed to the child `ads-plugin-host` process via command-line arguments.
#[derive(Debug, Clone)]
pub struct ChildTransportArgs {
    #[cfg(unix)]
    pub shm_fd: i32,
    #[cfg(unix)]
    pub h2c_notify_read_fd: i32,
    #[cfg(unix)]
    pub c2h_notify_write_fd: i32,
    #[cfg(windows)]
    pub mapping_name: String,
}

/// Live bidirectional dual-SPSC shared memory channel.
pub struct ShmChannel {
    base: NonNull<u8>,
    len: usize,
    role: ShmRole,
    codec: ShmFrameCodec,
    tx_seq: u64,
    rx_seq: u64,
    tx_scratch: Zeroizing<Vec<u8>>,
    rx_scratch: Zeroizing<Vec<u8>>,
    rpc_scratch: Zeroizing<Vec<u8>>,
    #[cfg(unix)]
    shm_fd: Option<i32>,
    #[cfg(unix)]
    tx_notify_fd: i32,
    #[cfg(unix)]
    rx_notify_fd: i32,
    #[cfg(windows)]
    mapping_handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: `ShmChannel` has exclusive ownership of its mapping and fd handles; each worker channel
// is used by only one thread at a time (checked out from the pool).
#[allow(unsafe_code)]
unsafe impl Send for ShmChannel {}

/// Lock-free worker-side view of shared-memory cancellation (`ShmHeader::call_cancelled`) and
/// ring-closure (`rx_ctrl.closed` / `tx_ctrl.closed`) atomics.
///
/// Holds an owning `Arc<Mutex<ShmChannel>>` so the underlying SHM mapping is guaranteed to stay
/// alive for the lifetime of this handle without requiring mutex acquisition on every check.
#[derive(Clone)]
pub struct ShmCancelHandle {
    base: NonNull<u8>,
    role: ShmRole,
    _owner: Arc<Mutex<ShmChannel>>,
}

// SAFETY: `ShmCancelHandle` only performs `AtomicU32::load(Ordering::Acquire)` on shared-memory
// atomics whose mapping lifetime is pinned by `_owner: Arc<Mutex<ShmChannel>>`.
#[allow(unsafe_code)]
unsafe impl Send for ShmCancelHandle {}
#[allow(unsafe_code)]
unsafe impl Sync for ShmCancelHandle {}

impl std::fmt::Debug for ShmCancelHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShmCancelHandle")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl ShmCancelHandle {
    /// Worker-side zero-IPC cancellation check: returns `true` when the host set
    /// `ShmHeader::call_cancelled` or either SPSC ring direction was closed.
    #[must_use]
    #[inline]
    #[allow(unsafe_code, clippy::cast_ptr_alignment)]
    pub fn is_cancelled(&self) -> bool {
        let (tx_off, rx_off) = match self.role {
            ShmRole::Host => (H2C_CTRL_OFFSET, C2H_CTRL_OFFSET),
            ShmRole::Child => (C2H_CTRL_OFFSET, H2C_CTRL_OFFSET),
        };
        // SAFETY: `_owner` pins the page-aligned `SHM_TOTAL_BYTES` mapping; offsets are 64B-aligned.
        unsafe {
            let hdr = &*self.base.as_ptr().cast::<ShmHeader>();
            let rx_ctrl = &*self.base.as_ptr().add(rx_off).cast::<RingControl>();
            let tx_ctrl = &*self.base.as_ptr().add(tx_off).cast::<RingControl>();
            hdr.call_cancelled.load(Ordering::Acquire) != 0
                || rx_ctrl.closed.load(Ordering::Acquire) != 0
                || tx_ctrl.closed.load(Ordering::Acquire) != 0
        }
    }
}

impl std::fmt::Debug for ShmChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShmChannel")
            .field("len", &self.len)
            .field("role", &self.role)
            .field("tx_seq", &self.tx_seq)
            .field("rx_seq", &self.rx_seq)
            .finish_non_exhaustive()
    }
}

/// Parent-side handles that must be closed in the parent right after `Command::spawn()`.
/// Includes `shm_fd` (since the parent's `mmap` retains a kernel reference to the SHM object)
/// and the two child-side pipe ends.
#[cfg(unix)]
#[derive(Debug)]
pub struct ParentPostSpawnFds {
    fds: [i32; 3],
}

#[cfg(unix)]
impl Drop for ParentPostSpawnFds {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        for fd in self.fds {
            if fd >= 0 {
                // SAFETY: Closing child-side descriptors in the parent after spawn.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

#[cfg(windows)]
#[derive(Debug)]
pub struct ParentPostSpawnFds;

impl ShmChannel {
    /// Creates a new host-side dual-SPSC shared memory channel and returns the channel,
    /// child CLI transport arguments, and post-spawn fd guard.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    pub fn create_host(
        codec: ShmFrameCodec,
    ) -> io::Result<(Self, ChildTransportArgs, ParentPostSpawnFds)> {
        let shm_fd_guard = FdGuard::new(create_unix_shm_fd(SHM_TOTAL_BYTES)?);
        let base_guard = MmapGuard::new(
            mmap_shm_fd(shm_fd_guard.fd(), SHM_TOTAL_BYTES)?,
            SHM_TOTAL_BYTES,
        );

        let (h2c_r, h2c_w) = create_pipe_pair_cloexec()?;
        let h2c_read_guard = FdGuard::new(h2c_r);
        let h2c_write_guard = FdGuard::new(h2c_w);

        let (c2h_r, c2h_w) = create_pipe_pair_cloexec()?;
        let c2h_read_guard = FdGuard::new(c2h_r);
        let c2h_write_guard = FdGuard::new(c2h_w);

        // All descriptors start with FD_CLOEXEC; `CommandExt::pre_exec` clears FD_CLOEXEC
        // strictly on the 3 child fds inside the forked child before `exec`.
        set_nonblocking(h2c_write_guard.fd())?;
        set_nonblocking(h2c_read_guard.fd())?;
        set_nonblocking(c2h_write_guard.fd())?;
        set_nonblocking(c2h_read_guard.fd())?;

        let base = base_guard.disarm();
        let shm_fd = shm_fd_guard.disarm();
        let h2c_r = h2c_read_guard.disarm();
        let h2c_w = h2c_write_guard.disarm();
        let c2h_r = c2h_read_guard.disarm();
        let c2h_w = c2h_write_guard.disarm();

        // Initialize shared memory header & ring control blocks.
        // SAFETY: `base` points to `SHM_TOTAL_BYTES` zero-initialized mapped memory.
        unsafe {
            // SAFETY: `base` is page-aligned (`mmap`), satisfying 64-byte alignment of `ShmHeader`.
            #[allow(clippy::cast_ptr_alignment)]
            let hdr = &*base.as_ptr().cast::<ShmHeader>();
            hdr.ring_capacity
                .store(SHM_RING_CAPACITY as u64, Ordering::Relaxed);
            hdr.magic.store(SHM_LAYOUT_MAGIC, Ordering::Release);
        }

        let channel = Self {
            base,
            len: SHM_TOTAL_BYTES,
            role: ShmRole::Host,
            codec,
            tx_seq: 1,
            rx_seq: 1,
            tx_scratch: Zeroizing::new(Vec::new()),
            rx_scratch: Zeroizing::new(Vec::new()),
            rpc_scratch: Zeroizing::new(Vec::new()),
            shm_fd: None, // Closed by `ParentPostSpawnFds` after spawn; `mmap` retains the object.
            tx_notify_fd: h2c_w,
            rx_notify_fd: c2h_r,
        };
        let child_args = ChildTransportArgs {
            shm_fd,
            h2c_notify_read_fd: h2c_r,
            c2h_notify_write_fd: c2h_w,
        };
        let post_spawn = ParentPostSpawnFds {
            fds: [shm_fd, h2c_r, c2h_w],
        };
        Ok((channel, child_args, post_spawn))
    }

    /// Attaches the child `ads-plugin-host` endpoint to inherited Unix descriptors.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    pub fn attach_child(args: &ChildTransportArgs, codec: ShmFrameCodec) -> io::Result<Self> {
        let base = mmap_shm_fd(args.shm_fd, SHM_TOTAL_BYTES)?;
        // SAFETY: `base` is page-aligned (`mmap`) and initialized by host.
        #[allow(clippy::cast_ptr_alignment)]
        let magic = unsafe {
            (&*base.as_ptr().cast::<ShmHeader>())
                .magic
                .load(Ordering::Acquire)
        };
        if magic != SHM_LAYOUT_MAGIC {
            // SAFETY: Unmapping on validation failure.
            unsafe {
                libc::munmap(base.as_ptr().cast(), SHM_TOTAL_BYTES);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SHM header magic",
            ));
        }
        Ok(Self {
            base,
            len: SHM_TOTAL_BYTES,
            role: ShmRole::Child,
            codec,
            tx_seq: 1,
            rx_seq: 1,
            tx_scratch: Zeroizing::new(Vec::new()),
            rx_scratch: Zeroizing::new(Vec::new()),
            rpc_scratch: Zeroizing::new(Vec::new()),
            shm_fd: Some(args.shm_fd),
            tx_notify_fd: args.c2h_notify_write_fd,
            rx_notify_fd: args.h2c_notify_read_fd,
        })
    }

    /// Creates a new host-side Windows shared memory mapping with a 128-bit CSPRNG name.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub fn create_host(
        codec: ShmFrameCodec,
    ) -> io::Result<(Self, ChildTransportArgs, ParentPostSpawnFds)> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Memory::{
            CreateFileMappingW, FILE_MAP_ALL_ACCESS, MapViewOfFile, PAGE_READWRITE,
        };

        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd).map_err(|e| io::Error::other(e.to_string()))?;
        let name = format!("Local\\ads-shm-{}", hex::encode(rnd));
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

        #[allow(clippy::cast_possible_truncation)]
        let low = (SHM_TOTAL_BYTES & 0xFFFF_FFFF) as u32;
        #[allow(clippy::cast_possible_truncation)]
        let high = ((SHM_TOTAL_BYTES as u64) >> 32) as u32;

        // SAFETY: Creating named pagefile-backed section with 128-bit random name.
        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                ptr::null(),
                PAGE_READWRITE,
                high,
                low,
                wide.as_ptr(),
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Mapping the full section.
        let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, SHM_TOTAL_BYTES) };
        let Some(base) = NonNull::new(view.Value.cast::<u8>()) else {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            return Err(err);
        };
        // SAFETY: Zero-initialized Windows section memory.
        unsafe {
            // SAFETY: `base` is page-aligned (`mmap`), satisfying 64-byte alignment of `ShmHeader`.
            #[allow(clippy::cast_ptr_alignment)]
            let hdr = &*base.as_ptr().cast::<ShmHeader>();
            hdr.ring_capacity
                .store(SHM_RING_CAPACITY as u64, Ordering::Relaxed);
            hdr.magic.store(SHM_LAYOUT_MAGIC, Ordering::Release);
        }
        Ok((
            Self {
                base,
                len: SHM_TOTAL_BYTES,
                role: ShmRole::Host,
                codec,
                tx_seq: 1,
                rx_seq: 1,
                tx_scratch: Zeroizing::new(Vec::new()),
                rx_scratch: Zeroizing::new(Vec::new()),
                rpc_scratch: Zeroizing::new(Vec::new()),
                mapping_handle: handle,
            },
            ChildTransportArgs { mapping_name: name },
            ParentPostSpawnFds,
        ))
    }

    /// Attaches the child `ads-plugin-host` endpoint to a Windows named mapping.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub fn attach_child(args: &ChildTransportArgs, codec: ShmFrameCodec) -> io::Result<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Memory::{
            FILE_MAP_ALL_ACCESS, MapViewOfFile, OpenFileMappingW,
        };

        let wide: Vec<u16> = args
            .mapping_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Opening named mapping created by parent host.
        let handle = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Mapping the full section.
        let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, SHM_TOTAL_BYTES) };
        let Some(base) = NonNull::new(view.Value.cast::<u8>()) else {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            return Err(err);
        };
        Ok(Self {
            base,
            len: SHM_TOTAL_BYTES,
            role: ShmRole::Child,
            codec,
            tx_seq: 1,
            rx_seq: 1,
            tx_scratch: Zeroizing::new(Vec::new()),
            rx_scratch: Zeroizing::new(Vec::new()),
            rpc_scratch: Zeroizing::new(Vec::new()),
            mapping_handle: handle,
        })
    }

    #[allow(unsafe_code, clippy::cast_ptr_alignment)]
    fn header(&self) -> &ShmHeader {
        // SAFETY: `self.base` is page-aligned (`mmap` / `MapViewOfFile`) and `>= SHM_HEADER_SIZE`.
        unsafe { &*self.base.as_ptr().cast::<ShmHeader>() }
    }

    /// Creates a lock-free [`ShmCancelHandle`] pinned to `owner`.
    #[must_use]
    pub fn cancel_handle(owner: &Arc<Mutex<Self>>) -> ShmCancelHandle {
        let (base, role) = {
            let ch = owner.lock().unwrap_or_else(PoisonError::into_inner);
            (ch.base, ch.role)
        };
        ShmCancelHandle {
            base,
            role,
            _owner: Arc::clone(owner),
        }
    }

    /// Resets the cooperative per-call cancellation flag in `ShmHeader` to `0` (host-only).
    #[inline]
    pub(crate) fn reset_call_cancelled(&self) {
        debug_assert_eq!(self.role, ShmRole::Host);
        self.header().call_cancelled.store(0, Ordering::Release);
    }

    /// Publishes cooperative cancellation (`call_cancelled = 1`) in `ShmHeader` (host-only).
    #[inline]
    pub(crate) fn set_call_cancelled(&self) {
        debug_assert_eq!(self.role, ShmRole::Host);
        self.header().call_cancelled.store(1, Ordering::Release);
    }

    /// Worker-side zero-IPC cancellation check on `&self` (`call_cancelled || rx.closed || tx.closed`).
    #[must_use]
    #[inline]
    pub fn is_call_cancelled_or_closed(&self) -> bool {
        let (tx_ctrl, _) = self.tx_ring();
        let (rx_ctrl, _) = self.rx_ring();
        self.header().call_cancelled.load(Ordering::Acquire) != 0
            || rx_ctrl.closed.load(Ordering::Acquire) != 0
            || tx_ctrl.closed.load(Ordering::Acquire) != 0
    }

    #[allow(unsafe_code, clippy::cast_ptr_alignment)]
    fn tx_ring(&self) -> (&RingControl, *mut u8) {
        let (ctrl_off, data_off) = match self.role {
            ShmRole::Host => (H2C_CTRL_OFFSET, H2C_DATA_OFFSET),
            ShmRole::Child => (C2H_CTRL_OFFSET, C2H_DATA_OFFSET),
        };
        // SAFETY: Offsets are strictly within `[0, SHM_TOTAL_BYTES)` and 64-byte aligned.
        unsafe {
            let ctrl = &*self.base.as_ptr().add(ctrl_off).cast::<RingControl>();
            let data = self.base.as_ptr().add(data_off);
            (ctrl, data)
        }
    }

    #[allow(unsafe_code, clippy::cast_ptr_alignment)]
    fn rx_ring(&self) -> (&RingControl, *mut u8) {
        let (ctrl_off, data_off) = match self.role {
            ShmRole::Host => (C2H_CTRL_OFFSET, C2H_DATA_OFFSET),
            ShmRole::Child => (H2C_CTRL_OFFSET, H2C_DATA_OFFSET),
        };
        // SAFETY: Offsets are strictly within `[0, SHM_TOTAL_BYTES)` and 64-byte aligned.
        unsafe {
            let ctrl = &*self.base.as_ptr().add(ctrl_off).cast::<RingControl>();
            let data = self.base.as_ptr().add(data_off);
            (ctrl, data)
        }
    }

    /// Marks the transmit ring as closed and wakes the peer.
    pub fn close(&self) {
        let (ctrl, _) = self.tx_ring();
        ctrl.closed.store(1, Ordering::Release);
        self.notify_peer();
    }

    /// Encodes `payload` into a 24B CRC32C frame and writes it to the transmit SPSC ring.
    pub fn send_frame(
        &mut self,
        status: FrameStatus,
        payload: &[u8],
        deadline: Option<Duration>,
        cancel: Option<&AtomicBool>,
    ) -> Result<u64, IpcFault> {
        self.send_frame_with_cancel(status, payload, deadline, cancel.map(CancelSignal::Flag))
    }

    pub(crate) fn send_frame_with_cancel(
        &mut self,
        status: FrameStatus,
        payload: &[u8],
        deadline: Option<Duration>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<u64, IpcFault> {
        let probe = || cancel.is_some_and(CancelSignal::is_cancelled);
        self.send_frame_with_probe(
            status,
            payload,
            deadline,
            cancel.as_ref().map(|_| &probe as &dyn Fn() -> bool),
        )
    }

    pub(crate) fn send_frame_with_probe(
        &mut self,
        status: FrameStatus,
        payload: &[u8],
        deadline: Option<Duration>,
        cancel_probe: Option<&dyn Fn() -> bool>,
    ) -> Result<u64, IpcFault> {
        let seq = self.tx_seq;
        if let Err(err) = self
            .codec
            .encode_frame_into(&mut self.tx_scratch, seq, status, payload)
        {
            scrub_and_reset_scratch(&mut self.tx_scratch);
            return Err(err);
        }
        self.transmit_tx_scratch(seq, payload.len(), deadline, cancel_probe)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_rpc_with_cancel<T: serde::Serialize>(
        &mut self,
        status: FrameStatus,
        call_id: u64,
        stream_id: u64,
        op: RpcOp,
        value: &T,
        deadline: Option<Duration>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<u64, IpcFault> {
        let probe = || cancel.is_some_and(CancelSignal::is_cancelled);
        self.send_rpc_with_probe(
            status,
            call_id,
            stream_id,
            op,
            value,
            deadline,
            cancel.as_ref().map(|_| &probe as &dyn Fn() -> bool),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_rpc_with_probe<T: serde::Serialize>(
        &mut self,
        status: FrameStatus,
        call_id: u64,
        stream_id: u64,
        op: RpcOp,
        value: &T,
        deadline: Option<Duration>,
        cancel_probe: Option<&dyn Fn() -> bool>,
    ) -> Result<u64, IpcFault> {
        if let Err(err) = encode_rpc_into(&mut self.rpc_scratch, call_id, stream_id, op, value) {
            scrub_and_reset_scratch(&mut self.rpc_scratch);
            return Err(err);
        }
        let payload_len = self.rpc_scratch.len();
        let seq = self.tx_seq;
        let encode_res =
            self.codec
                .encode_frame_into(&mut self.tx_scratch, seq, status, &self.rpc_scratch);
        scrub_and_reset_scratch(&mut self.rpc_scratch);
        if let Err(err) = encode_res {
            scrub_and_reset_scratch(&mut self.tx_scratch);
            return Err(err);
        }
        self.transmit_tx_scratch(seq, payload_len, deadline, cancel_probe)
    }

    fn transmit_tx_scratch(
        &mut self,
        seq: u64,
        payload_len: usize,
        deadline: Option<Duration>,
        cancel_probe: Option<&dyn Fn() -> bool>,
    ) -> Result<u64, IpcFault> {
        if self.tx_scratch.len() > SHM_RING_CAPACITY {
            scrub_and_reset_scratch(&mut self.tx_scratch);
            return Err(IpcFault::OversizedFrame {
                payload_len: u32::try_from(payload_len).unwrap_or(u32::MAX),
                max_payload_bytes: u32::try_from(SHM_RING_CAPACITY - SHM_FRAME_HEADER_LEN)
                    .unwrap_or(u32::MAX),
            });
        }

        let send_res = (|| {
            let start = Instant::now();
            let (ctrl, data_ptr) = self.tx_ring();
            let frame_slice: &[u8] = &self.tx_scratch;
            let need = frame_slice.len() as u64;

            loop {
                if cancel_probe.is_some_and(|f| f()) {
                    if self.role == ShmRole::Host {
                        // Cooperative cancel signal via `ShmHeader::call_cancelled` without
                        // immediate SIGKILL; `deadline` remains the hard kill backstop.
                        self.set_call_cancelled();
                    } else {
                        return Err(IpcFault::TruncatedOrTimedOutFrame(String::from(
                            "cancelled",
                        )));
                    }
                }
                if ctrl.closed.load(Ordering::Acquire) != 0 {
                    return Err(IpcFault::TruncatedOrTimedOutFrame(String::from(
                        "SHM channel closed",
                    )));
                }
                let write_pos = ctrl.write_pos.load(Ordering::Relaxed);
                let read_pos = ctrl.read_pos.load(Ordering::Acquire);
                let used = write_pos.saturating_sub(read_pos);
                let free = (SHM_RING_CAPACITY as u64).saturating_sub(used);
                if free >= need {
                    write_ring_bytes(data_ptr, write_pos, frame_slice);
                    ctrl.write_pos
                        .store(write_pos.wrapping_add(need), Ordering::Release);
                    self.notify_peer();
                    return Ok(());
                }
                if let Some(lim) = deadline
                    && start.elapsed() > lim
                {
                    return Err(IpcFault::TruncatedOrTimedOutFrame(format!(
                        "SHM tx ring full for >{}ms",
                        lim.as_millis()
                    )));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        })();

        scrub_and_reset_scratch(&mut self.tx_scratch);
        send_res?;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(seq)
    }

    /// Waits for and decodes the next 24B CRC32C frame from the receive SPSC ring.
    pub fn recv_frame(
        &mut self,
        deadline: Option<Duration>,
        cancel: Option<&AtomicBool>,
    ) -> Result<DecodedFrame, IpcFault> {
        self.recv_frame_with_cancel(deadline, cancel.map(CancelSignal::Flag))
    }

    pub(crate) fn recv_frame_with_cancel(
        &mut self,
        deadline: Option<Duration>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<DecodedFrame, IpcFault> {
        self.with_recv_frame(deadline, cancel, |borrowed| {
            Ok(DecodedFrame {
                seq: borrowed.seq,
                status: borrowed.status,
                payload: borrowed.payload.to_vec(),
            })
        })
    }

    /// Receives and validates the next frame into the channel's internal zeroizing `rx_scratch`,
    /// passes a borrowed [`DecodedFrameRef`] to `f`, and scrubs `rx_scratch` before returning.
    pub(crate) fn with_recv_frame<T, F>(
        &mut self,
        deadline: Option<Duration>,
        cancel: Option<CancelSignal<'_>>,
        f: F,
    ) -> Result<T, IpcFault>
    where
        F: FnOnce(DecodedFrameRef<'_>) -> Result<T, IpcFault>,
    {
        let probe = || cancel.is_some_and(CancelSignal::is_cancelled);
        let mut rx_buf = std::mem::replace(&mut self.rx_scratch, Zeroizing::new(Vec::new()));
        let res = self
            .recv_frame_into_with_probe(
                &mut rx_buf,
                deadline,
                cancel.as_ref().map(|_| &probe as &dyn Fn() -> bool),
            )
            .and_then(f);
        scrub_and_reset_scratch(&mut rx_buf);
        self.rx_scratch = rx_buf;
        res
    }

    /// Receives and validates the next frame into `frame_buf`, returning a zero-copy
    /// [`DecodedFrameRef`] borrowing `frame_buf`. The caller MUST call [`scrub_and_reset_scratch`]
    /// on `frame_buf` after processing the borrowed payload.
    pub(crate) fn recv_frame_into<'b>(
        &mut self,
        frame_buf: &'b mut Zeroizing<Vec<u8>>,
        deadline: Option<Duration>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<DecodedFrameRef<'b>, IpcFault> {
        let probe = || cancel.is_some_and(CancelSignal::is_cancelled);
        self.recv_frame_into_with_probe(
            frame_buf,
            deadline,
            cancel.as_ref().map(|_| &probe as &dyn Fn() -> bool),
        )
    }

    pub(crate) fn recv_frame_into_with_probe<'b>(
        &mut self,
        frame_buf: &'b mut Zeroizing<Vec<u8>>,
        deadline: Option<Duration>,
        cancel_probe: Option<&dyn Fn() -> bool>,
    ) -> Result<DecodedFrameRef<'b>, IpcFault> {
        scrub_and_reset_scratch(frame_buf);
        let start = Instant::now();
        let (ctrl, data_ptr) = self.rx_ring();

        // 1. Wait until at least 24-byte header is available.
        let read_pos = self.wait_for_bytes(
            ctrl,
            SHM_FRAME_HEADER_LEN as u64,
            start,
            deadline,
            cancel_probe,
        )?;
        let mut header = [0u8; SHM_FRAME_HEADER_LEN];
        read_ring_bytes(data_ptr, read_pos, &mut header);

        let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        if magic != ads_plugin::SHM_FRAME_MAGIC {
            return Err(IpcFault::InvalidMagic { found: magic });
        }
        let payload_len = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        if payload_len > self.codec.max_payload_bytes() {
            return Err(IpcFault::OversizedFrame {
                payload_len,
                max_payload_bytes: self.codec.max_payload_bytes(),
            });
        }
        let total_len = SHM_FRAME_HEADER_LEN
            .checked_add(payload_len as usize)
            .ok_or(IpcFault::OversizedFrame {
                payload_len,
                max_payload_bytes: self.codec.max_payload_bytes(),
            })?;
        if total_len > SHM_RING_CAPACITY {
            return Err(IpcFault::OversizedFrame {
                payload_len,
                max_payload_bytes: u32::try_from(SHM_RING_CAPACITY - SHM_FRAME_HEADER_LEN)
                    .unwrap_or(u32::MAX),
            });
        }

        // 2. Wait until full frame is available.
        let _ = self.wait_for_bytes(ctrl, total_len as u64, start, deadline, cancel_probe)?;

        frame_buf.resize(total_len, 0);
        read_ring_bytes(data_ptr, read_pos, &mut frame_buf[..total_len]);
        // Zeroize consumed ring bytes to prevent PII residue in shared memory.
        zeroize_ring_bytes(data_ptr, read_pos, total_len);
        ctrl.read_pos
            .store(read_pos.wrapping_add(total_len as u64), Ordering::Release);

        let expected_seq = self.rx_seq;
        // Validate header & CRC32C first without holding the return lifetime across the error branch.
        if let Err(err) =
            self.codec
                .decode_frame_borrowed(expected_seq, &frame_buf[..total_len], None)
        {
            scrub_and_reset_scratch(frame_buf);
            return Err(err);
        }
        self.rx_seq = self.rx_seq.wrapping_add(1);
        Ok(DecodedFrameRef {
            seq: expected_seq,
            status: FrameStatus::from_u32(u32::from_le_bytes([
                frame_buf[20],
                frame_buf[21],
                frame_buf[22],
                frame_buf[23],
            ]))
            .unwrap_or(FrameStatus::Ok),
            payload: &frame_buf[SHM_FRAME_HEADER_LEN..total_len],
        })
    }

    fn wait_for_bytes(
        &self,
        ctrl: &RingControl,
        need: u64,
        start: Instant,
        deadline: Option<Duration>,
        cancel_probe: Option<&dyn Fn() -> bool>,
    ) -> Result<u64, IpcFault> {
        loop {
            let read_pos = ctrl.read_pos.load(Ordering::Relaxed);
            let write_pos = ctrl.write_pos.load(Ordering::Acquire);
            if write_pos.saturating_sub(read_pos) >= need {
                return Ok(read_pos);
            }
            if cancel_probe.is_some_and(|f| f()) {
                if self.role == ShmRole::Host {
                    // Cooperative cancellation: publish `call_cancelled = 1` in `ShmHeader`
                    // without immediate SIGKILL; reserve SIGKILL strictly for `deadline`.
                    self.set_call_cancelled();
                } else {
                    return Err(IpcFault::TruncatedOrTimedOutFrame(String::from(
                        "cancelled",
                    )));
                }
            }
            if ctrl.closed.load(Ordering::Acquire) != 0 {
                // Re-check write_pos once more after observing closed.
                let w2 = ctrl.write_pos.load(Ordering::Acquire);
                if w2.saturating_sub(read_pos) >= need {
                    return Ok(read_pos);
                }
                return Err(IpcFault::TruncatedOrTimedOutFrame(String::from(
                    "peer closed SHM channel",
                )));
            }
            let wait_ms = if let Some(lim) = deadline {
                let elapsed = start.elapsed();
                if elapsed >= lim {
                    return Err(IpcFault::TruncatedOrTimedOutFrame(format!(
                        "frame wait elapsed {}ms exceeded deadline {}ms",
                        elapsed.as_millis(),
                        lim.as_millis()
                    )));
                }
                let rem_ms = lim.saturating_sub(elapsed).as_millis();
                i32::try_from(rem_ms.min(25)).unwrap_or(25).max(1)
            } else {
                25
            };

            if !self.wait_notify(wait_ms) {
                // Peer closed notify pipe (child crashed or host exited)!
                let w2 = ctrl.write_pos.load(Ordering::Acquire);
                if w2.saturating_sub(read_pos) >= need {
                    return Ok(read_pos);
                }
                return Err(IpcFault::TruncatedOrTimedOutFrame(String::from(
                    "peer process terminated (EOF on notify channel)",
                )));
            }
            if self.role == ShmRole::Host && cancel_probe.is_some_and(|f| f()) {
                self.set_call_cancelled();
            }
        }
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    fn notify_peer(&self) {
        let byte = 1u8;
        // SAFETY: Non-blocking 1-byte write to notify pipe; EAGAIN/EPIPE ignored.
        unsafe {
            let _ = libc::write(self.tx_notify_fd, (&raw const byte).cast(), 1);
        }
    }

    #[cfg(windows)]
    fn notify_peer(&self) {}

    /// Waits up to `timeout_ms` for a wakeup notification. Returns `false` on peer hangup/EOF.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    fn wait_notify(&self, timeout_ms: i32) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.rx_notify_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: Valid single `pollfd` on stack.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc <= 0 {
            return true;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            let mut drain = [0u8; 64];
            // SAFETY: Draining non-blocking notify pipe into stack buffer.
            let n =
                unsafe { libc::read(self.rx_notify_fd, drain.as_mut_ptr().cast(), drain.len()) };
            if n == 0 {
                return false;
            }
            return true;
        }
        (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) == 0
    }

    #[cfg(windows)]
    fn wait_notify(&self, timeout_ms: i32) -> bool {
        let ms = u64::try_from(timeout_ms.max(1)).unwrap_or(1).min(5);
        std::thread::sleep(Duration::from_millis(ms));
        true
    }
}

impl Drop for ShmChannel {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        scrub_and_reset_scratch(&mut self.tx_scratch);
        scrub_and_reset_scratch(&mut self.rx_scratch);
        scrub_and_reset_scratch(&mut self.rpc_scratch);
        self.close();
        #[cfg(unix)]
        {
            // SAFETY: Unmapping SHM region and closing owned fds.
            unsafe {
                libc::munmap(self.base.as_ptr().cast(), self.len);
                if let Some(fd) = self.shm_fd {
                    libc::close(fd);
                }
                libc::close(self.tx_notify_fd);
                libc::close(self.rx_notify_fd);
            }
        }
        #[cfg(windows)]
        {
            // SAFETY: Unmapping view and closing section handle.
            unsafe {
                let view = windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.base.as_ptr().cast(),
                };
                windows_sys::Win32::System::Memory::UnmapViewOfFile(view);
                windows_sys::Win32::Foundation::CloseHandle(self.mapping_handle);
            }
        }
    }
}

#[allow(unsafe_code)]
fn write_ring_bytes(ring_base: *mut u8, pos: u64, src: &[u8]) {
    let mask = SHM_RING_CAPACITY - 1;
    let start = usize::try_from(pos & (mask as u64)).unwrap_or(0);
    let first = (SHM_RING_CAPACITY - start).min(src.len());
    // SAFETY: `start + first <= SHM_RING_CAPACITY` and `src.len() <= SHM_RING_CAPACITY`.
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), ring_base.add(start), first);
        if first < src.len() {
            std::ptr::copy_nonoverlapping(src.as_ptr().add(first), ring_base, src.len() - first);
        }
    }
}

#[allow(unsafe_code)]
fn read_ring_bytes(ring_base: *const u8, pos: u64, dst: &mut [u8]) {
    let mask = SHM_RING_CAPACITY - 1;
    let start = usize::try_from(pos & (mask as u64)).unwrap_or(0);
    let first = (SHM_RING_CAPACITY - start).min(dst.len());
    // SAFETY: `start + first <= SHM_RING_CAPACITY` and `dst.len() <= SHM_RING_CAPACITY`.
    unsafe {
        std::ptr::copy_nonoverlapping(ring_base.add(start), dst.as_mut_ptr(), first);
        if first < dst.len() {
            std::ptr::copy_nonoverlapping(
                ring_base,
                dst.as_mut_ptr().add(first),
                dst.len() - first,
            );
        }
    }
}

#[allow(unsafe_code)]
fn zeroize_ring_bytes(ring_base: *mut u8, pos: u64, len: usize) {
    let mask = SHM_RING_CAPACITY - 1;
    let start = usize::try_from(pos & (mask as u64)).unwrap_or(0);
    let first = (SHM_RING_CAPACITY - start).min(len);
    // SAFETY: SPSC consumer owns `[read_pos, read_pos + len)` exclusively before advancing `read_pos`.
    unsafe {
        std::slice::from_raw_parts_mut(ring_base.add(start), first).zeroize();
        if first < len {
            std::slice::from_raw_parts_mut(ring_base, len - first).zeroize();
        }
    }
}

#[cfg(unix)]
struct FdGuard(Option<i32>);

#[cfg(unix)]
impl FdGuard {
    const fn new(fd: i32) -> Self {
        Self(Some(fd))
    }
    fn fd(&self) -> i32 {
        self.0.unwrap_or(-1)
    }
    fn disarm(mut self) -> i32 {
        self.0.take().unwrap_or(-1)
    }
}

#[cfg(unix)]
impl Drop for FdGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Some(fd) = self.0.take()
            && fd >= 0
        {
            // SAFETY: Closing owned fd on error-path unwind.
            unsafe {
                libc::close(fd);
            }
        }
    }
}

#[cfg(unix)]
struct MmapGuard {
    base: Option<NonNull<u8>>,
    len: usize,
}

#[cfg(unix)]
impl MmapGuard {
    const fn new(base: NonNull<u8>, len: usize) -> Self {
        Self {
            base: Some(base),
            len,
        }
    }
    fn disarm(mut self) -> NonNull<u8> {
        self.base.take().expect("MmapGuard disarmed twice")
    }
}

#[cfg(unix)]
impl Drop for MmapGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Some(base) = self.base.take() {
            // SAFETY: Unmapping owned `mmap` region on error-path unwind.
            unsafe {
                libc::munmap(base.as_ptr().cast(), self.len);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn create_unix_shm_fd(size: usize) -> io::Result<i32> {
    let name = c"ads_plugin_shm";
    // SAFETY: `memfd_create` with `MFD_CLOEXEC` prevents leaking SHM fds into unrelated children.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::cast_possible_wrap)]
    let rc = unsafe { libc::ftruncate(fd, size as libc::off_t) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

#[cfg(all(unix, not(target_os = "linux")))]
#[allow(unsafe_code)]
fn create_unix_shm_fd(size: usize) -> io::Result<i32> {
    use std::ffi::CString;
    let mut rnd = [0u8; 16];
    getrandom::fill(&mut rnd).map_err(|e| io::Error::other(e.to_string()))?;
    let path = std::env::temp_dir().join(format!("ads-shm-{}", hex::encode(rnd)));
    let cpath = CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shm temp path"))?;
    // SAFETY: Creating `0600` temp file with `O_CLOEXEC` and immediately unlinking it.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        let _ = libc::unlink(cpath.as_ptr());
    }
    #[allow(clippy::cast_possible_wrap)]
    let rc = unsafe { libc::ftruncate(fd, size as libc::off_t) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn mmap_shm_fd(fd: i32, size: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: Mapping `size` bytes of valid shared memory fd.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(ptr.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned null"))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn create_pipe_pair_cloexec() -> io::Result<(i32, i32)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element array; `O_CLOEXEC` prevents cross-worker fd leaks.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

#[cfg(all(unix, not(target_os = "linux")))]
#[allow(unsafe_code)]
fn create_pipe_pair_cloexec() -> io::Result<(i32, i32)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let r = FdGuard::new(fds[0]);
    let w = FdGuard::new(fds[1]);
    set_cloexec(r.fd())?;
    set_cloexec(w.fd())?;
    Ok((r.disarm(), w.disarm()))
}

#[cfg(all(unix, not(target_os = "linux")))]
#[allow(unsafe_code)]
fn set_cloexec(fd: i32) -> io::Result<()> {
    // SAFETY: Setting FD_CLOEXEC on an owned pipe descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Clears `FD_CLOEXEC` on `fd`. Intended strictly for use inside `CommandExt::pre_exec`
/// to inherit only the target worker's descriptors across `exec`.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn clear_cloexec(fd: i32) -> io::Result<()> {
    // SAFETY: Clearing FD_CLOEXEC on an inherited descriptor inside `pre_exec`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn set_nonblocking(fd: i32) -> io::Result<()> {
    // SAFETY: Setting O_NONBLOCK on an owned pipe descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(unsafe_code)]
    fn scrub_and_reset_scratch_zeroizes_used_bytes_before_clear_and_caps_retained_capacity() {
        let mut buf = Zeroizing::new(Vec::with_capacity(1024));
        buf.extend_from_slice(b"SUPER-SECRET-PII-PAYLOAD-4276-3800-1234-5679");
        let used = buf.len();
        let ptr = buf.as_ptr();

        scrub_and_reset_scratch(&mut buf);
        assert!(buf.is_empty());
        assert_eq!(buf.as_ptr(), ptr, "capacity <= 512 KiB must be retained");
        // SAFETY: `buf` retained the exact same allocation of `>= used` initialized zeroized bytes.
        let backing = unsafe { std::slice::from_raw_parts(buf.as_ptr(), used) };
        assert!(
            backing.iter().all(|&b| b == 0),
            "used slice must be explicitly zeroized before clear()"
        );

        // Oversized buffer (> 512 KiB) must zeroize and shrink back to `<= SCRATCH_RETAIN_CAP_BYTES`
        // (allowing allocator bucket rounding within a small margin, or exact `shrink_to`).
        let oversized = SCRATCH_RETAIN_CAP_BYTES * 2;
        buf.resize(oversized, 0xAA);
        assert!(buf.capacity() >= oversized);
        scrub_and_reset_scratch(&mut buf);
        assert!(buf.is_empty());
        assert!(
            buf.capacity() < oversized,
            "expected capacity to shrink below {oversized}, got {}",
            buf.capacity()
        );
    }

    #[cfg(unix)]
    #[test]
    fn shm_cancel_handle_observes_call_cancelled_reset_and_channel_close_with_zero_ipc() {
        let codec = ShmFrameCodec::default();
        let (host_ch, child_args, post_spawn) =
            ShmChannel::create_host(codec).expect("create host shm");
        let child_ch = ShmChannel::attach_child(&child_args, codec).expect("attach child shm");
        std::mem::forget(post_spawn);

        let child_arc = Arc::new(Mutex::new(child_ch));
        let cancel_handle = ShmChannel::cancel_handle(&child_arc);
        assert!(!cancel_handle.is_cancelled());

        host_ch.set_call_cancelled();
        assert!(cancel_handle.is_cancelled());

        host_ch.reset_call_cancelled();
        assert!(!cancel_handle.is_cancelled());

        // Host closing its transmit ring must immediately surface as cancelled on worker.
        host_ch.close();
        assert!(cancel_handle.is_cancelled());
    }
}
