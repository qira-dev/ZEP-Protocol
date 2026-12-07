use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Duration;
use zep_wire::{ErrorCode, FrameHeader, Lane, Opcode, HEADER_SIZE};

pub const DEFAULT_RING_SIZE: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub enum ShmError {
    Closed,
    PeerDead,
    Io(io::Error),
    Wire(ErrorCode),
}

impl From<io::Error> for ShmError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset => Self::Closed,
            _ => Self::Io(e),
        }
    }
}

/// Portable peer monitor for non-Linux targets (macOS / Windows): probes process liveness via
/// `kill(pid, 0)` (Unix) or `OpenProcess` + `WaitForSingleObject` (Windows). The loopback TCP
/// fallback also signals death with EOF; this monitor lets callers fail fast before blocking.
pub struct PidMonitor {
    pid: i32,
}

impl PidMonitor {
    pub fn open(pid: i32) -> io::Result<Self> {
        if pid <= 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
        }
        Ok(Self { pid })
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Returns `true` while the peer process exists (a zombie still counts as existing).
    #[cfg(unix)]
    pub fn is_alive(&self) -> bool {
        let rc = unsafe { libc::kill(self.pid, 0) };
        if rc == 0 {
            return true;
        }
        // EPERM means the process exists but is owned by another user.
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    #[cfg(windows)]
    pub fn is_alive(&self) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
        };
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, self.pid as u32) };
        if handle.is_null() {
            return false;
        }
        let wait = unsafe { WaitForSingleObject(handle, 0) };
        unsafe {
            CloseHandle(handle);
        }
        wait == WAIT_TIMEOUT
    }

    #[cfg(not(any(unix, windows)))]
    pub fn is_alive(&self) -> bool {
        true
    }
}

/// Cross-platform local IPC channel for macOS and Windows using `TCP_NODELAY` loopback
/// with the exact same 32-byte ZEP binary frame header and CRC32C validation.
pub struct ShmChannel {
    tx: TcpStream,
    rx: TcpStream,
    seq: u64,
    epoch: u32,
}

/// Independent TX half of a split portable [`ShmChannel`].
pub struct ShmSender {
    tx: TcpStream,
}

impl ShmSender {
    pub fn send_raw_frame(&self, header: &FrameHeader, payload: &[u8]) -> io::Result<()> {
        if header.payload_len as usize != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "header payload_len does not match payload slice length",
            ));
        }
        let mut tx = &self.tx;
        let hdr_bytes = header.encode();
        tx.write_all(&hdr_bytes)?;
        if !payload.is_empty() {
            tx.write_all(payload)?;
        }
        tx.flush()
    }

    pub fn mark_dead(&self) {
        let _ = self.tx.shutdown(Shutdown::Both);
    }
}

impl Drop for ShmSender {
    fn drop(&mut self) {
        let _ = self.tx.shutdown(Shutdown::Write);
    }
}

/// Independent RX half of a split portable [`ShmChannel`].
pub struct ShmReceiver {
    rx: TcpStream,
}

impl ShmReceiver {
    pub fn recv_frame_into(&self, buf: &mut Vec<u8>) -> Result<FrameHeader, ShmError> {
        let mut rx = &self.rx;
        let mut hdr_buf = [0u8; HEADER_SIZE];
        rx.read_exact(&mut hdr_buf)?;
        let hdr = FrameHeader::decode(&hdr_buf).map_err(ShmError::Wire)?;
        buf.clear();
        buf.resize(hdr.payload_len as usize, 0);
        if !buf.is_empty() {
            rx.read_exact(buf)?;
        }
        Ok(hdr)
    }

    pub fn recv_frame_into_or_dead(
        &self,
        buf: &mut Vec<u8>,
        peer: &PidMonitor,
    ) -> Result<FrameHeader, ShmError> {
        if !peer.is_alive() {
            return Err(ShmError::PeerDead);
        }
        self.recv_frame_into(buf)
    }

    pub fn peer_pid(&self) -> u32 {
        std::process::id()
    }

    pub fn mark_dead(&self) {
        let _ = self.rx.shutdown(Shutdown::Both);
    }
}

impl ShmChannel {
    /// Creates an authenticated local `(server, client)` channel pair on macOS and Windows.
    /// Verifies both client peer address and a 16-byte CSPRNG rendezvous token so a rogue
    /// local process racing to connect to the ephemeral loopback socket cannot hijack the pair.
    pub fn pair(_ring_size: usize, epoch: u32) -> io::Result<(Self, Self)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let mut token = [0u8; 16];
        getrandom::fill(&mut token).map_err(|e| io::Error::other(format!("csprng failed: {e}")))?;

        let mut cli_stream = TcpStream::connect(addr)?;
        cli_stream.set_nodelay(true)?;
        let cli_local = cli_stream.local_addr()?;
        cli_stream.write_all(&token)?;
        cli_stream.flush()?;

        let mut srv_stream_opt = None;
        for _ in 0..16 {
            let (mut candidate, peer_addr) = listener.accept()?;
            if peer_addr != cli_local {
                let _ = candidate.shutdown(Shutdown::Both);
                continue;
            }
            candidate.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut got = [0u8; 16];
            if candidate.read_exact(&mut got).is_ok() {
                let mut diff = 0u8;
                for (a, b) in token.iter().zip(got.iter()) {
                    diff |= a ^ b;
                }
                if diff == 0 {
                    candidate.set_read_timeout(None)?;
                    candidate.set_nodelay(true)?;
                    srv_stream_opt = Some(candidate);
                    break;
                }
            }
            let _ = candidate.shutdown(Shutdown::Both);
        }

        let srv_stream = srv_stream_opt.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "failed to authenticate local loopback rendezvous",
            )
        })?;

        let srv = Self {
            tx: srv_stream.try_clone()?,
            rx: srv_stream,
            seq: 0,
            epoch,
        };
        let cli = Self {
            tx: cli_stream.try_clone()?,
            rx: cli_stream,
            seq: 0,
            epoch,
        };
        Ok((srv, cli))
    }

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
        if header.payload_len as usize != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "header payload_len does not match payload slice length",
            ));
        }
        let mut tx = &self.tx;
        let hdr_bytes = header.encode();
        tx.write_all(&hdr_bytes)?;
        if !payload.is_empty() {
            tx.write_all(payload)?;
        }
        tx.flush()
    }

    pub fn send_frame(
        &mut self,
        opcode: Opcode,
        flags: u8,
        lane: Lane,
        stream_id: u32,
        payload: &[u8],
    ) -> io::Result<u64> {
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "payload exceeds u32::MAX"))?;
        let seq = self.next_seq();
        let hdr = FrameHeader::new(opcode, flags, lane, stream_id, payload_len, seq, self.epoch);
        self.send_raw_frame(&hdr, payload)?;
        Ok(seq)
    }

    pub fn recv_frame_into(&self, buf: &mut Vec<u8>) -> Result<FrameHeader, ShmError> {
        let mut rx = &self.rx;
        let mut hdr_buf = [0u8; HEADER_SIZE];
        rx.read_exact(&mut hdr_buf)?;
        let hdr = FrameHeader::decode(&hdr_buf).map_err(ShmError::Wire)?;
        buf.clear();
        buf.resize(hdr.payload_len as usize, 0);
        if !buf.is_empty() {
            rx.read_exact(buf)?;
        }
        Ok(hdr)
    }

    pub fn recv_frame_into_or_dead(
        &self,
        buf: &mut Vec<u8>,
        peer: &PidMonitor,
    ) -> Result<FrameHeader, ShmError> {
        if !peer.is_alive() {
            return Err(ShmError::PeerDead);
        }
        self.recv_frame_into(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use zep_wire::{flags, Lane, Opcode};

    #[test]
    fn portable_local_channel_roundtrip() {
        let (mut srv, mut cli) = ShmChannel::pair(64 * 1024, 1).unwrap();
        let handle = thread::spawn(move || {
            let mut buf = Vec::new();
            for i in 0..500u32 {
                let hdr = srv.recv_frame_into(&mut buf).unwrap();
                assert_eq!(hdr.opcode, Opcode::Exec);
                assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), i);
                srv.send_frame(Opcode::Result, flags::END_STREAM, Lane::ToolCall, 1, &buf)
                    .unwrap();
            }
        });

        let mut resp = Vec::new();
        let mut req = vec![0u8; 32];
        for i in 0..500u32 {
            req[0..4].copy_from_slice(&i.to_le_bytes());
            cli.send_frame(Opcode::Exec, flags::END_STREAM, Lane::ToolCall, 1, &req)
                .unwrap();
            let hdr = cli.recv_frame_into(&mut resp).unwrap();
            assert_eq!(hdr.opcode, Opcode::Result);
            assert_eq!(u32::from_le_bytes(resp[0..4].try_into().unwrap()), i);
        }
        handle.join().unwrap();
    }
}
