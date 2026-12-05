use std::ffi::CString;
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::os::fd::RawFd;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use zep_wire::{ErrorCode, FrameHeader, HEADER_SIZE};

pub const SHM_MAGIC: u64 = 0x5A45_505F_5348_4D31; // "ZEP_SHM1"
pub const DEFAULT_RING_SIZE: usize = 8 * 1024 * 1024; // 8 MiB power-of-two ring
const CTRL_SIZE: usize = 256;
const WRAP_SENTINEL: u32 = u32::MAX;

const STATE_ALIVE: u32 = 1;
const STATE_DEAD: u32 = 3;

#[repr(C, align(64))]
struct RingMeta {
    magic: u64,
    ring_size: u64,
    epoch: u32,
    flags: u32,
    peer_pid: u32,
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

    let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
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

    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let fds = ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const [RawFd; 4]);
                return Ok(fds);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing SCM_RIGHTS",
    ))
}

pub struct ShmRing {
    fd: RawFd,
    event_fd: RawFd,
    ptr: *mut u8,
    total_size: usize,
    ring_size: usize,
    mask: usize,
}

unsafe impl Send for ShmRing {}

impl ShmRing {
    pub fn create(label: &str, ring_size: usize, epoch: u32) -> io::Result<Self> {
        assert!(ring_size.is_power_of_two() && ring_size >= 4096);
        assert_eq!(size_of::<RingCtrl>(), CTRL_SIZE);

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
        let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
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
        // Inspect file size safely
        let mut st: libc::stat = unsafe { MaybeUninit::zeroed().assume_init() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let total = st.st_size as usize;
        if total <= CTRL_SIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "shm too small"));
        }
        let ring_size = total - CTRL_SIZE;
        if !ring_size.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ring size not power of two",
            ));
        }
        Self::map_existing(fd, event_fd, false, ring_size, 0)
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

        let ring = Self {
            fd,
            event_fd,
            ptr: ptr as *mut u8,
            total_size,
            ring_size,
            mask: ring_size - 1,
        };

        if init_ctrl {
            unsafe {
                ptr::write(
                    ring.ptr as *mut RingCtrl,
                    RingCtrl {
                        meta: RingMeta {
                            magic: SHM_MAGIC,
                            ring_size: ring_size as u64,
                            epoch,
                            flags: 0,
                            peer_pid: std::process::id(),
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
            if ctrl.meta.magic != SHM_MAGIC || ctrl.meta.ring_size as usize != ring_size {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad shm magic"));
            }
        }

        Ok(ring)
    }

    pub fn raw_fds(&self) -> (RawFd, RawFd) {
        (self.fd, self.event_fd)
    }

    pub fn epoch(&self) -> u32 {
        self.ctrl().meta.epoch
    }

    pub fn peer_pid(&self) -> u32 {
        self.ctrl().meta.peer_pid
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
        debug_assert_eq!(header.payload_len as usize, payload.len());
        let aligned_len = (HEADER_SIZE + payload.len() + 7) & !7;
        if aligned_len + 8 > self.ring_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame larger than shm ring",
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

        let mut spins = 0u32;
        loop {
            if ctrl.ctl.state.load(Ordering::Acquire) == STATE_DEAD {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "shm peer dead"));
            }
            let tail = ctrl.tail.val.load(Ordering::Acquire);
            let used = head.wrapping_sub(tail) as usize;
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
            let pos = (tail as usize) & self.mask;
            let data = self.data_ptr();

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
        let tx = ShmRing::attach(tx_fd, tx_efd)?;
        let rx = ShmRing::attach(rx_fd, rx_efd)?;
        Ok(Self {
            tx,
            rx,
            seq: 0,
            epoch,
        })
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
        let seq = self.next_seq();
        let hdr = FrameHeader::new(
            opcode,
            flags,
            lane,
            stream_id,
            payload.len() as u32,
            seq,
            self.epoch,
        );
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

impl Drop for ShmChannel {
    fn drop(&mut self) {
        self.tx.mark_dead();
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
}
