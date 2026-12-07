use std::ffi::CString;
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use zep_wire::{ErrorCode, FrameHeader, HEADER_SIZE};

pub const SHM_MAGIC: u64 = 0x5A45_505F_5348_4D31; // "ZEP_SHM1"
pub const DEFAULT_RING_SIZE: usize = 8 * 1024 * 1024; // 8 MiB power-of-two ring
pub const MIN_RING_SIZE: usize = 4096;
pub const MAX_RING_SIZE: usize = 64 * 1024 * 1024; // 64 MiB hard cap against OOM/mmap DoS
const CTRL_SIZE: usize = 256;
const WRAP_SENTINEL: u32 = u32::MAX;
const REQUIRED_RING_SEALS: libc::c_int =
    libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

const STATE_ALIVE: u32 = 1;
const STATE_DEAD: u32 = 3;

/// Shared control-page metadata. Every field is atomic so concurrent access across
/// `MAP_SHARED` processes through `&RingCtrl` never triggers Rust aliasing/data-race UB.
#[repr(C, align(64))]
struct RingMeta {
    magic: AtomicU64,
    ring_size: AtomicU64,
    epoch: AtomicU32,
    flags: AtomicU32,
    peer_pid: AtomicU32,
    _pad: [u8; 36],
}

#[repr(C, align(64))]
struct CacheLineU64 {
    val: AtomicU64,
    _pad: [u8; 56],
}

#[repr(C, align(64))]
struct CacheLineState {
    state: AtomicU32,
    wake_needed: AtomicU32,
    _pad: [u8; 56],
}

#[repr(C, align(64))]
struct RingCtrl {
    meta: RingMeta,
    head: CacheLineU64,
    tail: CacheLineU64,
    ctl: CacheLineState,
}

const _: () = assert!(size_of::<RingCtrl>() == CTRL_SIZE);

#[derive(Debug, Clone, Copy)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub fn peer_cred(stream: &UnixStream) -> io::Result<PeerCred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCred {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

pub fn send_fds(stream: &UnixStream, fds: &[RawFd; 4]) -> io::Result<()> {
    let mut byte = [b'Z'; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = CmsgBuf([0u8; 64]);
    let fds_bytes = size_of::<[RawFd; 4]>();
    let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) as usize };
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
        (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as usize;
        ptr::copy_nonoverlapping(fds.as_ptr() as *const u8, libc::CMSG_DATA(cmsg), fds_bytes);
    }

    let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short sendmsg for SCM_RIGHTS",
        ));
    }
    Ok(())
}

pub fn recv_fds(stream: &UnixStream) -> io::Result<[RawFd; 4]> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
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
            "eof waiting for SCM_RIGHTS",
        ));
    }

    // Collect every received FD into OwnedFd first so any error path closes all received FDs
    // with zero leak and never touches uninitialized stack memory or closes stdin (fd 0).
    let mut received: Vec<OwnedFd> = Vec::new();
    let header_len = unsafe { libc::CMSG_LEN(0) as usize };
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let cmsg_len = (*cmsg).cmsg_len;
                if cmsg_len >= header_len {
                    let payload = cmsg_len - header_len;
                    let count = payload / size_of::<RawFd>();
                    let data_ptr = libc::CMSG_DATA(cmsg) as *const RawFd;
                    for i in 0..count {
                        let raw = ptr::read_unaligned(data_ptr.add(i));
                        if raw >= 0 {
                            received.push(OwnedFd::from_raw_fd(raw));
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCM_RIGHTS control message truncated (MSG_CTRUNC)",
        ));
    }

    if received.len() != 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected exactly 4 SCM_RIGHTS fds, got {}", received.len()),
        ));
    }

    let mut it = received.into_iter();
    let f0 = it.next().unwrap().into_raw_fd();
    let f1 = it.next().unwrap().into_raw_fd();
    let f2 = it.next().unwrap().into_raw_fd();
    let f3 = it.next().unwrap().into_raw_fd();
    Ok([f0, f1, f2, f3])
}

pub struct ShmRing {
    fd: RawFd,
    event_fd: RawFd,
    ptr: *mut u8,
    total_size: usize,
    ring_size: usize,
    mask: usize,
    mark_dead_on_drop: bool,
}

unsafe impl Send for ShmRing {}

impl ShmRing {
    pub fn create(label: &str, ring_size: usize, epoch: u32) -> io::Result<Self> {
        if !(MIN_RING_SIZE..=MAX_RING_SIZE).contains(&ring_size) || !ring_size.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ring_size must be a power of two in 4 KiB..=64 MiB",
            ));
        }

        let cname = CString::new(label)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad label"))?;
        let fd = unsafe {
            libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let total_size = CTRL_SIZE + ring_size;
        if unsafe { libc::ftruncate(fd, total_size as libc::off_t) } != 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }

        // Seal ring size so a malicious or buggy peer can never shrink/SIGBUS the mapping
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, REQUIRED_RING_SEALS) } != 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }

        let event_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if event_fd < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }

        let ring = Self::map_existing(fd, event_fd, true, ring_size, epoch)?;
        Ok(ring)
    }

    pub fn attach(fd: RawFd, event_fd: RawFd) -> io::Result<Self> {
        if fd < 0 || event_fd < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative fd"));
        }
        // Take ownership immediately so any validation failure closes both fds cleanly.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let owned_efd = unsafe { OwnedFd::from_raw_fd(event_fd) };

        // Anti-SIGBUS: verify this is a sealed memfd whose size cannot be shrunk/grown by peer.
        let seals = unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_GET_SEALS) };
        if seals < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shm ring fd does not support sealing (not a memfd)",
            ));
        }
        if (seals & REQUIRED_RING_SEALS) != REQUIRED_RING_SEALS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shm ring fd missing required size seals (SIGBUS risk)",
            ));
        }

        // Inspect file type and size safely
        let mut st: libc::stat = unsafe { MaybeUninit::zeroed().assume_init() };
        if unsafe { libc::fstat(owned_fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shm ring fd is not a regular file",
            ));
        }
        if st.st_size <= CTRL_SIZE as libc::off_t {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "shm too small"));
        }
        let total = usize::try_from(st.st_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "shm size overflow"))?;
        let ring_size = total - CTRL_SIZE;
        if !(MIN_RING_SIZE..=MAX_RING_SIZE).contains(&ring_size) || !ring_size.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ring size out of bounds or not power of two",
            ));
        }
        Self::map_existing(
            owned_fd.into_raw_fd(),
            owned_efd.into_raw_fd(),
            false,
            ring_size,
            0,
        )
    }

    fn map_existing(
        fd: RawFd,
        event_fd: RawFd,
        init_ctrl: bool,
        ring_size: usize,
        epoch: u32,
    ) -> io::Result<Self> {
        let total_size = CTRL_SIZE + ring_size;
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                total_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            let e = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::close(event_fd);
            }
            return Err(e);
        }

        let mut ring = Self {
            fd,
            event_fd,
            ptr: ptr as *mut u8,
            total_size,
            ring_size,
            mask: ring_size - 1,
            mark_dead_on_drop: false,
        };

        if init_ctrl {
            unsafe {
                ptr::write(
                    ring.ptr as *mut RingCtrl,
                    RingCtrl {
                        meta: RingMeta {
                            magic: AtomicU64::new(SHM_MAGIC),
                            ring_size: AtomicU64::new(ring_size as u64),
                            epoch: AtomicU32::new(epoch),
                            flags: AtomicU32::new(0),
                            peer_pid: AtomicU32::new(std::process::id()),
                            _pad: [0u8; 36],
                        },
                        head: CacheLineU64 {
                            val: AtomicU64::new(0),
                            _pad: [0u8; 56],
                        },
                        tail: CacheLineU64 {
                            val: AtomicU64::new(0),
                            _pad: [0u8; 56],
                        },
                        ctl: CacheLineState {
                            state: AtomicU32::new(STATE_ALIVE),
                            wake_needed: AtomicU32::new(0),
                            _pad: [0u8; 56],
                        },
                    },
                );
            }
        } else {
            let ctrl = ring.ctrl();
            if ctrl.meta.magic.load(Ordering::Acquire) != SHM_MAGIC
                || ctrl.meta.ring_size.load(Ordering::Acquire) as usize != ring_size
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad shm magic"));
            }
        }

        ring.mark_dead_on_drop = true;
        Ok(ring)
    }

    pub fn raw_fds(&self) -> (RawFd, RawFd) {
        (self.fd, self.event_fd)
    }

    pub fn epoch(&self) -> u32 {
        self.ctrl().meta.epoch.load(Ordering::Acquire)
    }

    pub fn peer_pid(&self) -> u32 {
        self.ctrl().meta.peer_pid.load(Ordering::Acquire)
    }

    #[inline]
    fn ctrl(&self) -> &RingCtrl {
        unsafe { &*(self.ptr as *const RingCtrl) }
    }

    #[inline]
    fn data_ptr(&self) -> *mut u8 {
        unsafe { self.ptr.add(CTRL_SIZE) }
    }

    pub fn mark_dead(&self) {
        self.ctrl().ctl.state.store(STATE_DEAD, Ordering::SeqCst);
        self.signal_eventfd();
    }

    #[inline]
    fn signal_eventfd(&self) {
        let one: u64 = 1;
        unsafe {
            let _ = libc::write(
                self.event_fd,
                &one as *const u64 as *const libc::c_void,
                size_of::<u64>(),
            );
        }
    }

    fn wait_eventfd(&self, timeout_ms: i32) {
        let mut pfd = libc::pollfd {
            fd: self.event_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe {
            let rc = libc::poll(&mut pfd, 1, timeout_ms);
            if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut val: u64 = 0;
                let _ = libc::read(
                    self.event_fd,
                    &mut val as *mut u64 as *mut libc::c_void,
                    size_of::<u64>(),
                );
            }
        }
    }

    pub fn push_frame(&self, header: &FrameHeader, payload: &[u8]) -> io::Result<()> {
        if header.payload_len as usize != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "header payload_len does not match payload slice length",
            ));
        }
        let aligned_len = HEADER_SIZE
            .checked_add(payload.len())
            .and_then(|v| v.checked_add(7))
            .map(|v| v & !7)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame size overflow"))?;
        // Require aligned_len <= ring_size / 2 so wraparound padding (remaining < aligned_len)
        // plus aligned_len is ALWAYS strictly less than ring_size and can never permanently deadlock.
        if aligned_len > self.ring_size / 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame exceeds half of shm ring capacity",
            ));
        }

        let ctrl = self.ctrl();
        let head = ctrl.head.val.load(Ordering::Relaxed);
        let pos = (head as usize) & self.mask;
        let remaining = self.ring_size - pos;
        let (wrap, needed, write_off) = if remaining < aligned_len {
            (true, remaining + aligned_len, 0usize)
        } else {
            (false, aligned_len, pos)
        };
        if needed > self.ring_size || (wrap && pos + size_of::<u32>() > self.ring_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt shm head alignment",
            ));
        }

        let mut spins = 0u32;
        loop {
            if ctrl.ctl.state.load(Ordering::Acquire) == STATE_DEAD {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "shm peer dead"));
            }
            let tail = ctrl.tail.val.load(Ordering::Acquire);
            let used = head.wrapping_sub(tail) as usize;
            if used > self.ring_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt shm tail exceeds ring bounds",
                ));
            }
            if self.ring_size - used >= needed {
                break;
            }
            if spins < 256 {
                spins += 1;
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }

        let data = self.data_ptr();
        unsafe {
            if wrap {
                ptr::write_unaligned(data.add(pos) as *mut u32, WRAP_SENTINEL);
            }
            let hdr_bytes = header.encode();
            ptr::copy_nonoverlapping(hdr_bytes.as_ptr(), data.add(write_off), HEADER_SIZE);
            if !payload.is_empty() {
                ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    data.add(write_off + HEADER_SIZE),
                    payload.len(),
                );
            }
        }

        // Single atomic Release/SeqCst publish: consumer never sees a partial/torn frame.
        ctrl.head
            .val
            .store(head.wrapping_add(needed as u64), Ordering::SeqCst);
        if ctrl.ctl.wake_needed.swap(0, Ordering::SeqCst) != 0 {
            self.signal_eventfd();
        }
        Ok(())
    }

    fn wait_eventfd_or_pidfd(&self, pidfd: Option<RawFd>, timeout_ms: i32) -> bool {
        if let Some(pfd_raw) = pidfd {
            let mut pfds = [
                libc::pollfd {
                    fd: self.event_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: pfd_raw,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            unsafe {
                let rc = libc::poll(pfds.as_mut_ptr(), 2, timeout_ms);
                if rc > 0 {
                    if (pfds[0].revents & libc::POLLIN) != 0 {
                        let mut val: u64 = 0;
                        let _ = libc::read(
                            self.event_fd,
                            &mut val as *mut u64 as *mut libc::c_void,
                            size_of::<u64>(),
                        );
                    }
                    if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                        return true; // peer died!
                    }
                }
            }
            false
        } else {
            self.wait_eventfd(timeout_ms);
            false
        }
    }

    /// TOCTOU-safe consumer read: stack-copies 32B header first, validates magic/CRC/bounds,
    /// then copies payload into caller's private buffer.
    pub fn pop_frame_into(&self, out_payload: &mut Vec<u8>) -> Result<FrameHeader, ShmError> {
        self.pop_frame_into_inner(out_payload, None)
    }

    /// Same as `pop_frame_into`, but simultaneously monitors a Linux `pidfd` so a `SIGKILL`ed
    /// peer is detected in microseconds with `Err(ShmError::PeerDead)` and zero hang.
    pub fn pop_frame_into_with_pidfd(
        &self,
        out_payload: &mut Vec<u8>,
        peer: &PidMonitor,
    ) -> Result<FrameHeader, ShmError> {
        self.pop_frame_into_inner(out_payload, Some(peer.raw_fd()))
    }

    fn pop_frame_into_inner(
        &self,
        out_payload: &mut Vec<u8>,
        pidfd: Option<RawFd>,
    ) -> Result<FrameHeader, ShmError> {
        let ctrl = self.ctrl();
        loop {
            let mut tail = ctrl.tail.val.load(Ordering::Relaxed);
            let mut head = ctrl.head.val.load(Ordering::Acquire);

            if head == tail {
                let mut spins = 0u32;
                while head == tail && spins < 512 {
                    std::hint::spin_loop();
                    head = ctrl.head.val.load(Ordering::Acquire);
                    spins += 1;
                }
                if head == tail {
                    if ctrl.ctl.state.load(Ordering::Acquire) == STATE_DEAD {
                        return Err(ShmError::Closed);
                    }
                    ctrl.ctl.wake_needed.store(1, Ordering::SeqCst);
                    head = ctrl.head.val.load(Ordering::SeqCst);
                    if head == tail {
                        if ctrl.ctl.state.load(Ordering::Acquire) == STATE_DEAD {
                            return Err(ShmError::Closed);
                        }
                        let peer_died = self.wait_eventfd_or_pidfd(pidfd, 50);
                        ctrl.ctl.wake_needed.store(0, Ordering::Relaxed);
                        if peer_died {
                            // Re-check ring once in case peer wrote a final frame right before exit
                            if ctrl.head.val.load(Ordering::Acquire) == tail {
                                return Err(ShmError::PeerDead);
                            }
                        }
                        continue;
                    }
                    ctrl.ctl.wake_needed.store(0, Ordering::Relaxed);
                }
            }

            let avail = head.wrapping_sub(tail) as usize;
            if avail > self.ring_size {
                return Err(ShmError::Wire(ErrorCode::DecodeError));
            }
            let pos = (tail as usize) & self.mask;
            let data = self.data_ptr();

            if pos + size_of::<u32>() > self.ring_size {
                return Err(ShmError::Wire(ErrorCode::DecodeError));
            }

            // Check wrap sentinel
            let first_u32 = unsafe { ptr::read_unaligned(data.add(pos) as *const u32) };
            if first_u32 == WRAP_SENTINEL {
                let skip = self.ring_size - pos;
                if avail < skip {
                    return Err(ShmError::Wire(ErrorCode::DecodeError));
                }
                tail = tail.wrapping_add(skip as u64);
                ctrl.tail.val.store(tail, Ordering::Release);
                continue;
            }

            if avail < HEADER_SIZE || pos + HEADER_SIZE > self.ring_size {
                return Err(ShmError::Wire(ErrorCode::DecodeError));
            }

            // Stack-copy 32B header first (TOCTOU defense: never double-read from shared memory)
            let mut hdr_buf = [0u8; HEADER_SIZE];
            unsafe {
                ptr::copy_nonoverlapping(data.add(pos), hdr_buf.as_mut_ptr(), HEADER_SIZE);
            }
            let hdr = FrameHeader::decode(&hdr_buf).map_err(ShmError::Wire)?;

            let payload_len = hdr.payload_len as usize;
            let aligned_len = (HEADER_SIZE + payload_len + 7) & !7;
            if aligned_len > avail || pos + aligned_len > self.ring_size {
                return Err(ShmError::Wire(ErrorCode::PayloadTooLarge));
            }

            out_payload.clear();
            out_payload.resize(payload_len, 0);
            if payload_len > 0 {
                unsafe {
                    ptr::copy_nonoverlapping(
                        data.add(pos + HEADER_SIZE),
                        out_payload.as_mut_ptr(),
                        payload_len,
                    );
                }
            }

            ctrl.tail
                .val
                .store(tail.wrapping_add(aligned_len as u64), Ordering::Release);
            return Ok(hdr);
        }
    }
}

impl Drop for ShmRing {
    fn drop(&mut self) {
        if self.mark_dead_on_drop {
            self.mark_dead();
        }
        unsafe {
            libc::munmap(self.ptr as *mut libc::c_void, self.total_size);
            libc::close(self.fd);
            libc::close(self.event_fd);
        }
    }
}

#[derive(Debug)]
pub enum ShmError {
    Closed,
    PeerDead,
    Io(io::Error),
    Wire(ErrorCode),
}

/// Linux `pidfd_open` peer crash monitor.
/// Kernel wakes `poll(POLLIN)` in microseconds the instant the peer process exits or is SIGKILLed.
pub struct PidMonitor {
    fd: RawFd,
    pid: i32,
}

impl PidMonitor {
    pub fn open(pid: i32) -> io::Result<Self> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) as RawFd };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, pid })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Returns `Ok(true)` if the peer process has exited/died within `timeout_ms` (0 = non-blocking).
    pub fn wait_exit(&self, timeout_ms: i32) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0)
    }

    pub fn is_dead(&self) -> io::Result<bool> {
        self.wait_exit(0)
    }
}

impl Drop for PidMonitor {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

impl From<io::Error> for ShmError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub struct ShmChannel {
    pub tx: ShmRing,
    pub rx: ShmRing,
    seq: u64,
    epoch: u32,
}

impl ShmChannel {
    /// Creates a connected local `(server, client)` SHM ring pair via `UnixStream::pair()`.
    pub fn pair(ring_size: usize, epoch: u32) -> io::Result<(Self, Self)> {
        let (s_sock, c_sock) = UnixStream::pair()?;
        let (srv, _) = Self::accept_over_unix(&s_sock, ring_size, epoch)?;
        let cli = Self::connect_over_unix(&c_sock, epoch)?;
        Ok((srv, cli))
    }

    /// Server-side bootstrap: creates two sealed memfd rings + two eventfds,
    /// sends client-oriented FDs via SCM_RIGHTS over UnixStream.
    pub fn accept_over_unix(
        stream: &UnixStream,
        ring_size: usize,
        epoch: u32,
    ) -> io::Result<(Self, PeerCred)> {
        let cred = peer_cred(stream)?;
        // s2c = server writes (tx), client reads (rx)
        // c2s = client writes (tx), server reads (rx)
        let s2c = ShmRing::create("zep_s2c", ring_size, epoch)?;
        let c2s = ShmRing::create("zep_c2s", ring_size, epoch)?;

        let (s2c_fd, s2c_efd) = s2c.raw_fds();
        let (c2s_fd, c2s_efd) = c2s.raw_fds();
        // Client receives [client_tx=c2s, client_rx=s2c]
        send_fds(stream, &[c2s_fd, c2s_efd, s2c_fd, s2c_efd])?;

        Ok((
            Self {
                tx: s2c,
                rx: c2s,
                seq: 0,
                epoch,
            },
            cred,
        ))
    }

    /// Client-side bootstrap: receives sealed memfd + eventfd FDs via SCM_RIGHTS.
    pub fn connect_over_unix(stream: &UnixStream, epoch: u32) -> io::Result<Self> {
        let [tx_fd, tx_efd, rx_fd, rx_efd] = recv_fds(stream)?;
        // Guard rx FDs so if attaching tx fails, rx FDs are never leaked.
        let rx_fd_guard = unsafe { OwnedFd::from_raw_fd(rx_fd) };
        let rx_efd_guard = unsafe { OwnedFd::from_raw_fd(rx_efd) };
        let tx = ShmRing::attach(tx_fd, tx_efd)?;
        let rx = ShmRing::attach(rx_fd_guard.into_raw_fd(), rx_efd_guard.into_raw_fd())?;
        Ok(Self {
            tx,
            rx,
            seq: 0,
            epoch,
        })
    }

    /// Splits the bidirectional SHM channel into independent send and receive halves so
    /// concurrent writers and readers never deadlock on a shared channel lock.
    pub fn split(self) -> (ShmSender, ShmReceiver) {
        (ShmSender { tx: self.tx }, ShmReceiver { rx: self.rx })
    }

    pub fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn send_raw_frame(&self, header: &FrameHeader, payload: &[u8]) -> io::Result<()> {
        self.tx.push_frame(header, payload)
    }

    pub fn send_frame(
        &mut self,
        opcode: zep_wire::Opcode,
        flags: u8,
        lane: zep_wire::Lane,
        stream_id: u32,
        payload: &[u8],
    ) -> io::Result<u64> {
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "payload exceeds u32::MAX"))?;
        let seq = self.next_seq();
        let hdr = FrameHeader::new(opcode, flags, lane, stream_id, payload_len, seq, self.epoch);
        self.tx.push_frame(&hdr, payload)?;
        Ok(seq)
    }

    pub fn recv_frame_into(&self, buf: &mut Vec<u8>) -> Result<FrameHeader, ShmError> {
        self.rx.pop_frame_into(buf)
    }

    pub fn recv_frame_into_or_dead(
        &self,
        buf: &mut Vec<u8>,
        peer: &PidMonitor,
    ) -> Result<FrameHeader, ShmError> {
        self.rx.pop_frame_into_with_pidfd(buf, peer)
    }
}

/// Independent TX half of a split [`ShmChannel`].
pub struct ShmSender {
    tx: ShmRing,
}

impl ShmSender {
    pub fn send_raw_frame(&self, header: &FrameHeader, payload: &[u8]) -> io::Result<()> {
        self.tx.push_frame(header, payload)
    }

    pub fn mark_dead(&self) {
        self.tx.mark_dead();
    }
}

/// Independent RX half of a split [`ShmChannel`].
pub struct ShmReceiver {
    rx: ShmRing,
}

impl ShmReceiver {
    pub fn recv_frame_into(&self, buf: &mut Vec<u8>) -> Result<FrameHeader, ShmError> {
        self.rx.pop_frame_into(buf)
    }

    pub fn recv_frame_into_or_dead(
        &self,
        buf: &mut Vec<u8>,
        peer: &PidMonitor,
    ) -> Result<FrameHeader, ShmError> {
        self.rx.pop_frame_into_with_pidfd(buf, peer)
    }

    pub fn peer_pid(&self) -> u32 {
        self.rx.peer_pid()
    }

    pub fn mark_dead(&self) {
        self.rx.mark_dead();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::thread;
    use zep_wire::{flags, Lane, Opcode};

    #[test]
    fn shm_ring_wraparound_and_10k_frames() {
        let (s_sock, c_sock) = UnixStream::pair().unwrap();
        let server_handle = thread::spawn(move || {
            let (mut ch, _cred) = ShmChannel::accept_over_unix(&s_sock, 16 * 1024, 1).unwrap();
            let mut buf = Vec::new();
            for i in 0..10_000u32 {
                let hdr = ch.recv_frame_into(&mut buf).unwrap();
                assert_eq!(hdr.opcode, Opcode::Exec);
                assert_eq!(buf.len(), 64);
                assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), i);
                ch.send_frame(
                    Opcode::Result,
                    flags::END_STREAM,
                    Lane::ToolCall,
                    hdr.stream_id,
                    &buf,
                )
                .unwrap();
            }
        });

        let mut client = ShmChannel::connect_over_unix(&c_sock, 1).unwrap();
        let mut resp = Vec::new();
        let mut req = vec![0u8; 64];
        for i in 0..10_000u32 {
            req[0..4].copy_from_slice(&i.to_le_bytes());
            client
                .send_frame(Opcode::Exec, flags::END_STREAM, Lane::ToolCall, 1, &req)
                .unwrap();
            let hdr = client.recv_frame_into(&mut resp).unwrap();
            assert_eq!(hdr.opcode, Opcode::Result);
            assert_eq!(u32::from_le_bytes(resp[0..4].try_into().unwrap()), i);
        }
        server_handle.join().unwrap();
    }

    #[test]
    fn audit_regression_attach_rejects_unsealed_memfd_and_bad_sizes() {
        let cname = CString::new("unsealed_ring").unwrap();
        let raw_fd = unsafe {
            libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        assert!(raw_fd >= 0);
        assert_eq!(
            unsafe { libc::ftruncate(raw_fd, (CTRL_SIZE + 4096) as libc::off_t) },
            0
        );
        let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(efd >= 0);

        // Must refuse unsealed memfd (anti-SIGBUS) and close both fds cleanly.
        let err = ShmRing::attach(raw_fd, efd).err().expect("must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("seals"));

        // Creating an oversized or non-power-of-two ring returns Err instead of panicking.
        assert!(ShmRing::create("too_big", MAX_RING_SIZE * 2, 1).is_err());
        assert!(ShmRing::create("bad_pow2", 5000, 1).is_err());
    }

    #[test]
    fn audit_regression_push_frame_rejects_over_half_ring_and_hostile_tail() {
        let ring = ShmRing::create("audit_push", 4096, 1).unwrap();
        // > half ring (2048B) must be rejected immediately so wraparound can never deadlock.
        let big = vec![0xABu8; 2048];
        let big_hdr = FrameHeader::new(Opcode::Data, 0, Lane::ToolCall, 1, big.len() as u32, 1, 1);
        let err = ring.push_frame(&big_hdr, &big).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Corrupt tail so `head - tail > ring_size`: must return InvalidData, never panic/underflow.
        ring.ctrl()
            .tail
            .val
            .store(u64::MAX - 10_000, Ordering::SeqCst);
        let small = b"hi";
        let small_hdr = FrameHeader::new(Opcode::Data, 0, Lane::ToolCall, 1, 2, 2, 1);
        let err = ring.push_frame(&small_hdr, small).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn audit_regression_recv_fds_rejects_short_scm_rights_without_closing_fd0() {
        let (a, b) = UnixStream::pair().unwrap();
        let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(efd >= 0);
        let owned = unsafe { OwnedFd::from_raw_fd(efd) };
        crate::slab::send_fd_with_bytes(&a, owned.as_raw_fd(), b"Z").unwrap();
        let err = recv_fds(&b).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("expected exactly 4"));
    }
}
