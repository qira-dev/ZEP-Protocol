//! Local IPC transport for ZEP:
//! - On **Linux**: zero-copy sealed `memfd_create` ring buffers (`SO_PEERCRED`, `SCM_RIGHTS`,
//!   `eventfd`, `pidfd_open`) plus sealed immutable `memfd` slabs (`F_SEAL_WRITE`) for zero-copy
//!   TOCTOU-proof transfer of large blobs.
//! - On **macOS, FreeBSD, OpenBSD & POSIX Unix**: POSIX `shm_open` + `mmap` shared-memory
//!   segments (`posix_shm`) paired with the portable zero-`unsafe` `ShmChannel` loopback API.
//! - On **Windows**: portable zero-`unsafe` local IPC over `TCP_NODELAY` loopback sharing the
//!   exact same 32-byte ZEP wire framing and `ShmChannel` API.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod slab;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "linux")]
pub use slab::{SealedSlab, SealedSlabView, MAX_SLAB_SIZE};

#[cfg(unix)]
pub mod posix_shm;
#[cfg(unix)]
pub use posix_shm::PosixShmSegment;

#[cfg(not(target_os = "linux"))]
mod portable;
#[cfg(not(target_os = "linux"))]
pub use portable::*;
