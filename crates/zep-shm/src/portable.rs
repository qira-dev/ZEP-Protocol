use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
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

/// Portable peer monitor stub for non-Linux targets (macOS / Windows).
pub struct PidMonitor {
    pid: i32,
}

impl PidMonitor {
    pub fn open(pid: i32) -> io::Result<Self> {
        Ok(Self { pid })
    }

    pub fn pid(&self) -> i32 {
        self.pid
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

impl ShmChannel {
    /// Creates a connected local `(server, client)` channel pair on macOS and Windows.
    pub fn pair(_ring_size: usize, epoch: u32) -> io::Result<(Self, Self)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let cli_stream = TcpStream::connect(addr)?;
        let (srv_stream, _) = listener.accept()?;
        cli_stream.set_nodelay(true)?;
        srv_stream.set_nodelay(true)?;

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

    pub fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn send_raw_frame(&self, header: &FrameHeader, payload: &[u8]) -> io::Result<()> {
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
        _peer: &PidMonitor,
    ) -> Result<FrameHeader, ShmError> {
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
