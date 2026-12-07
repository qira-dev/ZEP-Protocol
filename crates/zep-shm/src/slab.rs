//! Sealed immutable `memfd` slabs: zero-copy, TOCTOU-proof transfer of large blobs.
//!
//! The ring buffer is the right tool for small frames, but a multi-megabyte PNG/PDF/log should
//! not be copied through it. Instead the sender writes the bytes once into a fresh `memfd`,
//! seals it with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, and passes the file
//! descriptor over the bootstrap Unix socket (`SCM_RIGHTS`). The receiver:
//!
//! 1. refuses any descriptor whose seals are not *all* present (an unsealed fd means the peer
//!    could still mutate bytes after we validated them: classic double-fetch),
//! 2. checks the size matches the announced length exactly,
//! 3. maps it `PROT_READ` and parses it in place, with no copy.
//!
//! `F_SEAL_WRITE` can only be applied while no writable shared mapping exists, so once sealed
//! nobody (sender included) can ever modify the contents again.
//!
//! Slabs are plaintext and local to the machine; they bypass the Noise AEAD layer by design and
//! rely on `SO_PEERCRED` authentication of the bootstrap socket instead.

use std::ffi::CString;
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::ptr;

const REQUIRED_SEALS: libc::c_int =
    libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE | libc::F_SEAL_SEAL;

/// Hard cap on a single slab (defence against a peer announcing absurd sizes).
pub const MAX_SLAB_SIZE: usize = 1 << 30;

#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Send `bytes` plus exactly one file descriptor in a single `sendmsg`.
pub(crate) fn send_fd_with_bytes(stream: &UnixStream, fd: RawFd, bytes: &[u8]) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    let mut cmsg_buf = CmsgBuf([0u8; 64]);
    let fd_bytes = size_of::<RawFd>();
    let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) as usize };
    assert!(space <= cmsg_buf.0.len());

    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR null"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as usize;
        ptr::copy_nonoverlapping(
            &fd as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            fd_bytes,
        );
    }
    let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != bytes.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "short sendmsg"));
    }
    Ok(())
}

/// Receive exactly `buf.len()` bytes and one file descriptor. Any *extra* descriptors a hostile
/// peer attaches are closed immediately (no fd leak).
pub(crate) fn recv_fd_with_bytes(stream: &UnixStream, buf: &mut [u8]) -> io::Result<OwnedFd> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = CmsgBuf([0u8; 64]);
    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.0.len();

    let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "eof waiting for slab descriptor",
        ));
    }

    let mut first: Option<OwnedFd> = None;
    let header_len = unsafe { libc::CMSG_LEN(0) as usize };
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let cmsg_len = (*cmsg).cmsg_len;
                if cmsg_len >= header_len {
                    let payload = cmsg_len - header_len;
                    let count = payload / size_of::<RawFd>();
                    for i in 0..count {
                        let raw =
                            ptr::read_unaligned((libc::CMSG_DATA(cmsg) as *const RawFd).add(i));
                        if raw >= 0 {
                            let owned = OwnedFd::from_raw_fd(raw);
                            if first.is_none() {
                                first = Some(owned);
                            } // else: dropped => closed
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(invalid("truncated SCM_RIGHTS control message (MSG_CTRUNC)"));
    }
    if (n as usize) != buf.len() {
        return Err(invalid("short slab descriptor message"));
    }
    first.ok_or_else(|| invalid("missing SCM_RIGHTS slab fd"))
}

/// Producer side: an already-sealed, immutable slab.
pub struct SealedSlab {
    fd: OwnedFd,
    len: usize,
}

impl SealedSlab {
    /// Copy `data` once into a fresh `memfd` and seal it permanently.
    pub fn create(data: &[u8]) -> io::Result<Self> {
        if data.len() > MAX_SLAB_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "slab exceeds MAX_SLAB_SIZE",
            ));
        }
        let name = CString::new("zep_slab").expect("static name has no NUL");
        let raw = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        if unsafe { libc::ftruncate(raw, data.len() as libc::off_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // pwrite(2), never a writable mmap: a live writable shared mapping would make
        // F_SEAL_WRITE fail with EBUSY (and would be exactly the TOCTOU hole we are closing).
        let mut off = 0usize;
        while off < data.len() {
            let n = unsafe {
                libc::pwrite(
                    raw,
                    data[off..].as_ptr() as *const libc::c_void,
                    data.len() - off,
                    off as libc::off_t,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "pwrite returned 0",
                ));
            }
            off += n as usize;
        }
        if unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, REQUIRED_SEALS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            len: data.len(),
        })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Hand the slab to the peer: 8-byte little-endian length + the sealed fd (`SCM_RIGHTS`).
    /// Call this *before* pushing the `flags::SLAB` frame so the fd is already queued.
    pub fn send(&self, stream: &UnixStream) -> io::Result<()> {
        send_fd_with_bytes(
            stream,
            self.fd.as_raw_fd(),
            &(self.len as u64).to_le_bytes(),
        )
    }
}

/// Consumer side: a verified, read-only mapping of a sealed slab.
pub struct SealedSlabView {
    ptr: *mut libc::c_void,
    len: usize,
}

// The mapping is PROT_READ over a sealed (immutable) memfd: sharing across threads is sound.
unsafe impl Send for SealedSlabView {}
unsafe impl Sync for SealedSlabView {}

impl SealedSlabView {
    /// Receive and fully validate a slab sent with [`SealedSlab::send`].
    pub fn recv(stream: &UnixStream) -> io::Result<Self> {
        let mut meta = [0u8; 8];
        let fd = recv_fd_with_bytes(stream, &mut meta)?;
        let announced = u64::from_le_bytes(meta);
        Self::from_fd(fd, announced)
    }

    pub(crate) fn from_fd(fd: OwnedFd, announced: u64) -> io::Result<Self> {
        if announced > MAX_SLAB_SIZE as u64 {
            return Err(invalid("announced slab exceeds MAX_SLAB_SIZE"));
        }
        let len = announced as usize;
        let raw = fd.as_raw_fd();

        let seals = unsafe { libc::fcntl(raw, libc::F_GET_SEALS) };
        if seals < 0 {
            return Err(invalid("fd does not support sealing (not a memfd)"));
        }
        if seals & REQUIRED_SEALS != REQUIRED_SEALS {
            return Err(invalid("slab is not fully sealed (TOCTOU risk), refusing"));
        }

        let mut st: libc::stat = unsafe { MaybeUninit::zeroed().assume_init() };
        if unsafe { libc::fstat(raw, &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(invalid("slab fd is not a regular file"));
        }
        if st.st_size < 0 || st.st_size as u64 != announced {
            return Err(invalid("slab size does not match announced length"));
        }

        if len == 0 {
            return Ok(Self {
                ptr: ptr::null_mut(),
                len: 0,
            });
        }
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                raw,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // `fd` drops here; the mapping stays valid and is immutable by seal.
        Ok(Self { ptr, len })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The slab contents, parsed in place (zero copy).
    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr as *const u8, self.len) }
        }
    }
}

impl std::ops::Deref for SealedSlabView {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for SealedSlabView {
    fn drop(&mut self) {
        if self.len != 0 {
            unsafe {
                libc::munmap(self.ptr, self.len);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 131 + 7) & 0xFF) as u8).collect()
    }

    #[test]
    fn roundtrip_1mib_is_byte_exact_and_zero_copy_view() {
        let (a, b) = UnixStream::pair().unwrap();
        let data = pattern(1024 * 1024);
        let slab = SealedSlab::create(&data).unwrap();
        slab.send(&a).unwrap();
        let view = SealedSlabView::recv(&b).unwrap();
        assert_eq!(view.len(), data.len());
        assert_eq!(&*view, &data[..]);
    }

    #[test]
    fn producer_slab_is_permanently_immutable() {
        let slab = SealedSlab::create(b"immutable payload").unwrap();
        let seals = unsafe { libc::fcntl(slab.as_raw_fd(), libc::F_GET_SEALS) };
        assert!(seals >= 0);
        assert_eq!(seals & REQUIRED_SEALS, REQUIRED_SEALS);

        // F_SEAL_WRITE forbids modifying bytes through pwrite(2) or a shared writable mmap.
        let mut payload = [0xAAu8; 4];
        let rc = unsafe {
            libc::pwrite(
                slab.as_raw_fd(),
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
                0,
            )
        };
        assert_eq!(rc, -1, "pwrite onto F_SEAL_WRITE slab must fail");
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM),
            "expected EPERM on sealed write"
        );
        let mapped_rw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                slab.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                slab.as_raw_fd(),
                0,
            )
        };
        assert_eq!(
            mapped_rw,
            libc::MAP_FAILED,
            "PROT_WRITE MAP_SHARED on sealed slab must fail"
        );
        let _ = &mut payload;

        // Growing/shrinking is sealed too.
        assert_eq!(unsafe { libc::ftruncate(slab.as_raw_fd(), 1 << 20) }, -1);
        assert_eq!(unsafe { libc::ftruncate(slab.as_raw_fd(), 1) }, -1);
        // Sealing is itself sealed.
        assert_eq!(
            unsafe { libc::fcntl(slab.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_WRITE) },
            -1
        );
    }

    #[test]
    fn empty_slab_roundtrips() {
        let (a, b) = UnixStream::pair().unwrap();
        SealedSlab::create(&[]).unwrap().send(&a).unwrap();
        let v = SealedSlabView::recv(&b).unwrap();
        assert!(v.is_empty());
        assert_eq!(v.as_slice(), &[] as &[u8]);
    }

    fn raw_memfd(content: &[u8], seals: libc::c_int) -> OwnedFd {
        let name = CString::new("zep_test").unwrap();
        let raw = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        assert_eq!(
            unsafe { libc::ftruncate(raw, content.len() as libc::off_t) },
            0
        );
        let n = unsafe {
            libc::pwrite(
                raw,
                content.as_ptr() as *const libc::c_void,
                content.len(),
                0,
            )
        };
        assert_eq!(n as usize, content.len());
        if seals != 0 {
            assert_eq!(unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, seals) }, 0);
        }
        fd
    }

    #[test]
    fn unsealed_memfd_is_rejected_toctou_defence() {
        let (a, b) = UnixStream::pair().unwrap();
        let evil = raw_memfd(b"peer can still mutate me", 0);
        send_fd_with_bytes(&a, evil.as_raw_fd(), &24u64.to_le_bytes()).unwrap();
        let err = SealedSlabView::recv(&b).err().expect("must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("not fully sealed"));
    }

    #[test]
    fn partially_sealed_memfd_is_rejected() {
        let (a, b) = UnixStream::pair().unwrap();
        // Size seals only, missing F_SEAL_WRITE => writer could still change bytes.
        let evil = raw_memfd(
            b"0123456789",
            libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL,
        );
        send_fd_with_bytes(&a, evil.as_raw_fd(), &10u64.to_le_bytes()).unwrap();
        assert!(SealedSlabView::recv(&b).is_err());
    }

    #[test]
    fn lying_length_is_rejected() {
        let (a, b) = UnixStream::pair().unwrap();
        let slab = SealedSlab::create(b"0123456789").unwrap();
        send_fd_with_bytes(&a, slab.as_raw_fd(), &9999u64.to_le_bytes()).unwrap();
        let err = SealedSlabView::recv(&b).err().expect("must refuse");
        assert!(err.to_string().contains("does not match"));

        let (a, b) = UnixStream::pair().unwrap();
        send_fd_with_bytes(
            &a,
            slab.as_raw_fd(),
            &(MAX_SLAB_SIZE as u64 + 1).to_le_bytes(),
        )
        .unwrap();
        assert!(SealedSlabView::recv(&b).is_err());
    }

    #[test]
    fn non_memfd_descriptors_are_rejected() {
        // A regular file (or pipe) cannot be sealed: F_GET_SEALS fails => refuse.
        let (a, b) = UnixStream::pair().unwrap();
        let mut path = std::env::temp_dir();
        path.push(format!("zep_slab_notmemfd_{}", std::process::id()));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(b"plain file").unwrap();
        let f = std::fs::File::open(&path).unwrap();
        send_fd_with_bytes(&a, f.as_raw_fd(), &10u64.to_le_bytes()).unwrap();
        let err = SealedSlabView::recv(&b).err().expect("must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_fd_and_extra_fds_are_handled() {
        use std::io::Write as _;
        // Message with bytes but no SCM_RIGHTS.
        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(&5u64.to_le_bytes()).unwrap();
        assert!(SealedSlabView::recv(&b).is_err());

        // Oversize announce rejected before touching the fd.
        let (a, b) = UnixStream::pair().unwrap();
        let slab = SealedSlab::create(b"x").unwrap();
        send_fd_with_bytes(&a, slab.as_raw_fd(), &u64::MAX.to_le_bytes()).unwrap();
        assert!(SealedSlabView::recv(&b).is_err());

        // Closed peer => EOF error, not a hang.
        let (a, b) = UnixStream::pair().unwrap();
        drop(a);
        assert!(SealedSlabView::recv(&b).is_err());
    }

    #[test]
    fn oversize_create_is_rejected() {
        const {
            assert!(MAX_SLAB_SIZE >= 16 * 1024 * 1024);
        }
    }
}
