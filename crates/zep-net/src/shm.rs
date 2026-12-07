#![forbid(unsafe_code)]

use crate::{BoxFuture, NetError, ZepFrame, ZepTransport};
use std::sync::{Arc, Mutex};
use zep_shm::{PidMonitor, ShmChannel, ShmError, ShmReceiver, ShmSender};
use zep_wire::FrameHeader;

/// Local `zep+shm://` adapter implementing the unified `ZepTransport` trait.
/// Uses independent TX and RX locks so concurrent sends never deadlock against a blocked receive.
pub struct ShmTransport {
    tx: Arc<Mutex<ShmSender>>,
    rx: Arc<Mutex<ShmReceiver>>,
    peer_monitor: Option<Arc<PidMonitor>>,
    seq: u64,
    epoch: u32,
}

impl ShmTransport {
    pub fn new(ch: ShmChannel) -> Self {
        let epoch = ch.epoch();
        let (tx, rx) = ch.split();
        Self {
            tx: Arc::new(Mutex::new(tx)),
            rx: Arc::new(Mutex::new(rx)),
            peer_monitor: None,
            seq: 0,
            epoch,
        }
    }

    /// Attaches a peer process monitor (`pidfd_open` on Linux) so SIGKILLed peers
    /// immediately wake blocked `recv_frame` calls with `NetError::Closed`.
    pub fn new_with_peer_pid(ch: ShmChannel, peer_pid: i32) -> Self {
        let mut t = Self::new(ch);
        if let Ok(mon) = PidMonitor::open(peer_pid) {
            t.peer_monitor = Some(Arc::new(mon));
        }
        t
    }
}

impl ZepTransport for ShmTransport {
    fn transport_name(&self) -> &'static str {
        "zep+shm://"
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn epoch(&self) -> u32 {
        self.epoch
    }

    fn send_raw_frame<'a>(
        &'a mut self,
        header: &'a FrameHeader,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), NetError>> {
        let tx = Arc::clone(&self.tx);
        let hdr = *header;
        let data = payload.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                tx.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .send_raw_frame(&hdr, &data)
            })
            .await
            .map_err(|e| NetError::Transport(format!("shm join: {e}")))?
            .map_err(NetError::Io)
        })
    }

    fn recv_frame(&mut self) -> BoxFuture<'_, Result<ZepFrame, NetError>> {
        let rx = Arc::clone(&self.rx);
        let peer_monitor = self.peer_monitor.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut buf = Vec::new();
                let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                let res = if let Some(mon) = &peer_monitor {
                    guard.recv_frame_into_or_dead(&mut buf, mon)
                } else {
                    guard.recv_frame_into(&mut buf)
                };
                let hdr = res.map_err(|e| match e {
                    ShmError::Closed | ShmError::PeerDead => NetError::Closed,
                    ShmError::Wire(code) => NetError::Wire(code),
                    ShmError::Io(io_err) => NetError::Io(io_err),
                })?;
                Ok(ZepFrame {
                    header: hdr,
                    payload: buf,
                })
            })
            .await
            .map_err(|e| NetError::Transport(format!("shm join: {e}")))?
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        let tx = Arc::clone(&self.tx);
        Box::pin(async move {
            tx.lock().unwrap_or_else(|e| e.into_inner()).mark_dead();
            Ok(())
        })
    }
}
