//! Portable POSIX shared-memory (`shm_open` + `ftruncate` + `mmap`) local IPC slab.
//!
//! Provides fast local shared-memory transfer on macOS, FreeBSD, OpenBSD, NetBSD, and other POSIX
//! Unix systems where Linux-specific `memfd_create` / `F_SEAL_WRITE` are not present.
//! Names are kept strictly <= 24 characters (`/<prefix>_<pid>_<seq>`) to respect macOS's 31-byte
//! `PSHMNAMLEN` limit.

use std::ffi::CString;
use std::io;
use std::mem::MaybeUninit;
use std::ptr;

/// Hard upper bound on a single POSIX shared-memory segment (256 MiB).
pub const MAX_POSIX_SHM_SIZE: usize = 256 * 1024 * 1024;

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

fn random_shm_name() -> io::Result<CString> {
    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand).map_err(|e| io::Error::other(format!("csprng failed: {e}")))?;
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    // 20 bytes total ("/zp_" + 16 hex), strictly < 31-byte macOS PSHMNAMLEN.
    let raw_name = format!("/zp_{hex}");
    CString::new(raw_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid posix shm name"))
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
    /// Creates a new owner-only (`0600`) POSIX shared-memory segment of `len` bytes
    /// using an unguessable CSPRNG name.
    pub fn create(len: usize) -> io::Result<Self> {
        if len == 0 || len > MAX_POSIX_SHM_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "posix shm length must be in 1..=MAX_POSIX_SHM_SIZE",
            ));
        }
        let mut last_err = None;
        let mut created = None;
        for _ in 0..8 {
            let name = random_shm_name()?;
            let fd = unsafe {
                call_shm_open(
                    name.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                    0o600,
                )
            };
            if fd >= 0 {
                created = Some((name, fd));
                break;
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::AlreadyExists {
                last_err = Some(e);
                continue;
            }
            return Err(e);
        }
        let (name, fd) = created.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::AlreadyExists, "shm name collision")
            })
        })?;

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

    /// Attaches read-only to an existing POSIX shared-memory segment by name after verifying
    /// via `fstat` that the backing object is at least `len` bytes (preventing `SIGBUS`).
    pub fn attach_readonly(name_str: &str, len: usize) -> io::Result<Self> {
        if len == 0 || len > MAX_POSIX_SHM_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "posix shm length must be in 1..=MAX_POSIX_SHM_SIZE",
            ));
        }
        if !name_str.starts_with('/') || name_str.len() >= 31 || name_str[1..].contains('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid posix shm name format",
            ));
        }
        let name = CString::new(name_str)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid posix shm name"))?;
        let fd = unsafe { call_shm_open(name.as_ptr(), libc::O_RDONLY, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut st: libc::stat = unsafe { MaybeUninit::zeroed().assume_init() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        if st.st_size < 0 || (st.st_size as u64) < (len as u64) {
            unsafe { libc::close(fd) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "posix shm backing segment smaller than requested len (SIGBUS guard)",
            ));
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

    /// Snapshot-copies the segment into an owned `Vec<u8>`. Prefer this over [`Self::as_slice`]
    /// when reading from a peer-created segment so callers never double-fetch shared memory.
    pub fn read_copy(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.len];
        unsafe {
            ptr::copy_nonoverlapping(self.ptr, out.as_mut_ptr(), self.len);
        }
        out
    }

    /// Borrows the mapped segment as a byte slice.
    ///
    /// # Safety
    /// Only sound when protocol synchronization guarantees the producer has stopped mutating
    /// the segment prior to publication and for the entire lifetime of the returned slice.
    /// Prefer [`Self::read_copy`] when reading from a peer-created segment.
    pub unsafe fn as_slice(&self) -> &[u8] {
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
        assert!(name.starts_with("/zp_"));
        writer.as_mut_slice().unwrap()[0..11].copy_from_slice(b"ZEP-POSIX4!");

        let mut reader = PosixShmSegment::attach_readonly(&name, 4096).unwrap();
        assert_eq!(&reader.read_copy()[0..11], b"ZEP-POSIX4!");
        assert_eq!(unsafe { &reader.as_slice()[0..11] }, b"ZEP-POSIX4!");
        assert!(reader.as_mut_slice().is_err());

        // Oversize attach must be rejected via fstat before mmap (anti-SIGBUS).
        // Use 256 KiB so it exceeds Darwin/ARM64 16 KiB (and even 64 KiB) kernel page rounding.
        let oversize = PosixShmSegment::attach_readonly(&name, 256 * 1024);
        assert!(oversize.is_err());

        drop(reader);
        drop(writer);
        // After owner drop, segment is unlinked and re-attaching must fail.
        assert!(PosixShmSegment::attach_readonly(&name, 4096).is_err());
    }
}
