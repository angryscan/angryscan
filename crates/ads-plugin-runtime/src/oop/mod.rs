//! Out-of-process native plugin isolation (`NativeOutOfProcess`): dual SPSC SHM rings,
//! bidirectional v1.2 RPC protocol, OS containment, `ads-plugin-host` worker loop, and bounded
//! worker pool.

pub mod containment;
pub mod host;
pub mod pool;
pub mod protocol;
pub mod shm;

pub use host::run_host_from_env_args;
pub use pool::{
    DEFAULT_MAX_OOP_WORKERS, NativeOutOfProcessRuntime, OutOfProcessExportSession,
    OutOfProcessPool, OutOfProcessPoolConfig, effective_pool_size, resolve_plugin_host_binary,
};
pub use protocol::MAX_OOP_BULK_CHUNK_BYTES;
