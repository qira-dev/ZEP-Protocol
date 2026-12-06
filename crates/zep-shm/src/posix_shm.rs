//! Portable POSIX shared-memory (`shm_open` + `ftruncate` + `mmap`) local IPC slab.
//!
//! Provides fast local shared-memory transfer on macOS, FreeBSD, OpenBSD, NetBSD, and other POSIX
//! Unix systems where Linux-specific `memfd_create` / `F_SEAL_WRITE` are not present.
//! Names are kept strictly <= 24 characters (`/<prefix>_<pid>_<seq>`) to respect macOS's 31-byte
//! `PSHMNAMLEN` limit.

use std::ffi::CString;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

static SHM_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(target_vendor = "apple")]
unsafe fn call_shm_open(
    name: *const libc::c_char,
    oflag: libc::c_int,
    mode: libc::c_uint,
) -> libc::c_int {
    libc::shm_open(name, oflag, mode)
}

#[cfg(not(target_vendor = "apple"))]
unsafe fn call_shm_open(
    name: *const libc::c_char,
    oflag: libc::c_int,
    mode: libc::mode_t,
) -> libc::c_int {
    libc::shm_open(name, oflag, mode)
}

/// A POSIX shared-memory segment backed by `shm_open` + `mmap(MAP_SHARED)`.
/// Automatically unmaps, closes, and unlinks (when owned) on `Drop`.
pub struct PosixShmSegment {
    name: CString,
    fd: libc::c_int,
    ptr: *mut u8,
    len: usize,
    owner: bool,
}

unsafe impl Send for PosixShmSegment {}

impl PosixShmSegment {
    /// Creates a new owner-only (`0600`) POSIX shared-memory segment of `len` bytes.
    pub fn create(len: usize) -> io::Result<Self> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "posix shm length must be > 0",
            ));
        }
        let seq = SHM_SEQ.fetch_add(1, Ordering::Relaxed);
        let raw_name = format!("/zp_{}_{}", std::process::id(), seq);
        let name = CString::new(raw_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid posix shm name"))?;

        let fd = unsafe {
            call_shm_open(
                name.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        if unsafe { libc::ftruncate(fd, len as libc::off_t) } != 0 {
            let e = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::shm_unlink(name.as_ptr());
            }
            return Err(e);
        }

        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let e = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::shm_unlink(name.as_ptr());
            }
            return Err(e);
        }

        Ok(Self {
            name,
            fd,
            ptr: mapped as *mut u8,
            len,
            owner: true,
        })
    }

    /// Attaches read-only to an existing POSIX shared-memory segment by name.
    pub fn attach_readonly(name_str: &str, len: usize) -> io::Result<Self> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "posix shm length must be > 0",
            ));
        }
        let name = CString::new(name_str)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid posix shm name"))?;
        let fd = unsafe { call_shm_open(name.as_ptr(), libc::O_RDONLY, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        Ok(Self {
            name,
            fd,
            ptr: mapped as *mut u8,
            len,
            owner: false,
        })
    }

    pub fn name(&self) -> &str {
        self.name.to_str().unwrap_or("")
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    pub fn as_mut_slice(&mut self) -> io::Result<&mut [u8]> {
        if !self.owner {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot mutate read-only attached posix shm segment",
            ));
        }
        Ok(unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) })
    }
}

impl Drop for PosixShmSegment {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr as *mut libc::c_void, self.len);
            libc::close(self.fd);
            if self.owner {
                libc::shm_unlink(self.name.as_ptr());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_shm_create_attach_read_and_cleanup() {
        let mut writer = PosixShmSegment::create(4096).unwrap();
        let name = writer.name().to_owned();
        assert!(name.len() < 31, "name must respect macOS PSHMNAMLEN");
        writer.as_mut_slice().unwrap()[0..11].copy_from_slice(b"ZEP-POSIX4!");

        let mut reader = PosixShmSegment::attach_readonly(&name, 4096).unwrap();
        assert_eq!(&reader.as_slice()[0..11], b"ZEP-POSIX4!");
        assert!(reader.as_mut_slice().is_err());

        drop(reader);
        drop(writer);
        // After owner drop, segment is unlinked and re-attaching must fail.
        assert!(PosixShmSegment::attach_readonly(&name, 4096).is_err());
    }
}
