#![forbid(unsafe_code)]

use crate::{BoxFuture, NetError, ZepFrame, ZepTransport};
use std::sync::{Arc, Mutex};
use zep_shm::{ShmChannel, ShmError};
use zep_wire::FrameHeader;

/// Local `zep+shm://` adapter implementing the unified `ZepTransport` trait.
pub struct ShmTransport {
    ch: Arc<Mutex<ShmChannel>>,
    epoch: u32,
}

impl ShmTransport {
    pub fn new(ch: ShmChannel) -> Self {
        let epoch = ch.epoch();
        Self {
            ch: Arc::new(Mutex::new(ch)),
            epoch,
        }
    }
}

impl ZepTransport for ShmTransport {
    fn transport_name(&self) -> &'static str {
        "zep+shm://"
    }

    fn next_seq(&mut self) -> u64 {
        self.ch.lock().unwrap().next_seq()
    }

    fn epoch(&self) -> u32 {
        self.epoch
    }

    fn send_raw_frame<'a>(
        &'a mut self,
        header: &'a FrameHeader,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), NetError>> {
        let ch = Arc::clone(&self.ch);
        let hdr = *header;
        let data = payload.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || ch.lock().unwrap().send_raw_frame(&hdr, &data))
                .await
                .map_err(|e| NetError::Transport(format!("shm join: {e}")))?
                .map_err(NetError::Io)
        })
    }

    fn recv_frame(&mut self) -> BoxFuture<'_, Result<ZepFrame, NetError>> {
        let ch = Arc::clone(&self.ch);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut buf = Vec::new();
                let hdr = ch
                    .lock()
                    .unwrap()
                    .recv_frame_into(&mut buf)
                    .map_err(|e| match e {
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
}
