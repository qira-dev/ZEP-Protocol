//! Local IPC transport for ZEP:
//! - On **Linux**: zero-copy sealed `memfd_create` ring buffers + `SO_PEERCRED` + `SCM_RIGHTS`
//!   + `eventfd` + `pidfd_open` peer crash monitor.
//! - On **macOS & Windows**: portable zero-`unsafe` local IPC fallback over `TCP_NODELAY` loopback
//!   sharing the exact same 32-byte ZEP wire framing and `ShmChannel` API.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(target_os = "linux"))]
mod portable;
#[cfg(not(target_os = "linux"))]
pub use portable::*;
