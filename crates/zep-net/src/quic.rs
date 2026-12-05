#![forbid(unsafe_code)]

use crate::tls::{build_client_tls_config, build_server_tls_config, SelfSignedCert};
use crate::{BoxFuture, NetError, ZepFrame, ZepTransport};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use zep_wire::{FrameHeader, HEADER_SIZE};

const ZEP_QUIC_ALPN: &[u8] = b"zep/1";

/// Remote `zep+quic://` server mapping each ZEP session/stream 1:1 onto QUIC bidirectional streams.
pub struct QuicServer {
    endpoint: Endpoint,
}

impl QuicServer {
    pub fn bind(addr: SocketAddr, cert: &SelfSignedCert) -> Result<Self, NetError> {
        let tls = build_server_tls_config(cert, vec![ZEP_QUIC_ALPN.to_vec()])?;
        let quic_tls = QuicServerConfig::try_from(tls)
            .map_err(|e| NetError::Transport(format!("quic server tls: {e}")))?;
        let server_cfg = ServerConfig::with_crypto(Arc::new(quic_tls));
        let endpoint = Endpoint::server(server_cfg, addr)
            .map_err(|e| NetError::Transport(format!("quic bind: {e}")))?;
        Ok(Self { endpoint })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.endpoint.local_addr().map_err(NetError::Io)
    }

    /// Accepts the next inbound QUIC connection (including 0-RTT early-data reconnects)
    /// and its primary bidirectional ZEP stream.
    pub async fn accept(&self) -> Result<QuicTransport, NetError> {
        let incoming = self.endpoint.accept().await.ok_or(NetError::Closed)?;
        let connecting = incoming
            .accept()
            .map_err(|e| NetError::Transport(format!("quic accept start: {e}")))?;
        let conn = match connecting.into_0rtt() {
            Ok((conn, _zero_rtt_accepted)) => conn,
            Err(connecting) => connecting
                .await
                .map_err(|e| NetError::Transport(format!("quic accept: {e}")))?,
        };
        let (send, recv) = conn
            .accept_bi()
            .await
            .map_err(|e| NetError::Transport(format!("quic accept_bi: {e}")))?;
        Ok(QuicTransport {
            _endpoint: None,
            conn,
            send,
            recv,
            seq: 0,
            epoch: 1,
        })
    }
}

/// Reusable `zep+quic://` client endpoint holding TLS 1.3 session tickets for true 0-RTT reconnect.
pub struct QuicClientEndpoint {
    endpoint: Endpoint,
}

impl QuicClientEndpoint {
    pub fn new(trusted_cert_der: &[u8]) -> Result<Self, NetError> {
        let tls = build_client_tls_config(trusted_cert_der, vec![ZEP_QUIC_ALPN.to_vec()])?;
        let quic_tls = QuicClientConfig::try_from(tls)
            .map_err(|e| NetError::Transport(format!("quic client tls: {e}")))?;
        let client_cfg = ClientConfig::new(Arc::new(quic_tls));

        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut endpoint = Endpoint::client(bind_addr)
            .map_err(|e| NetError::Transport(format!("quic client bind: {e}")))?;
        endpoint.set_default_client_config(client_cfg);
        Ok(Self { endpoint })
    }

    /// Standard 1-RTT QUIC connect (warms the TLS 1.3 session ticket cache for future 0-RTT calls).
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<QuicTransport, NetError> {
        let conn = self
            .endpoint
            .connect(addr, server_name)
            .map_err(|e| NetError::Transport(format!("quic connect start: {e}")))?
            .await
            .map_err(|e| NetError::Transport(format!("quic connect: {e}")))?;
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(format!("quic open_bi: {e}")))?;
        Ok(QuicTransport {
            _endpoint: None,
            conn,
            send,
            recv,
            seq: 0,
            epoch: 1,
        })
    }

    /// Reconnects using QUIC 0-RTT early data whenever a cached TLS 1.3 session ticket exists.
    /// Returns `(transport, used_0rtt)` where `used_0rtt == true` means 0-RTT streams opened
    /// immediately without waiting for the TLS handshake round-trip.
    pub async fn connect_0rtt(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<(QuicTransport, bool), NetError> {
        let connecting = self
            .endpoint
            .connect(addr, server_name)
            .map_err(|e| NetError::Transport(format!("quic 0rtt start: {e}")))?;
        let (conn, used_0rtt) = match connecting.into_0rtt() {
            Ok((conn, _zero_rtt_accepted)) => (conn, true),
            Err(connecting) => {
                let conn = connecting
                    .await
                    .map_err(|e| NetError::Transport(format!("quic 1rtt fallback: {e}")))?;
                (conn, false)
            }
        };
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(format!("quic open_bi: {e}")))?;
        Ok((
            QuicTransport {
                _endpoint: None,
                conn,
                send,
                recv,
                seq: 0,
                epoch: 1,
            },
            used_0rtt,
        ))
    }
}

/// Remote `zep+quic://` bidirectional stream implementing `ZepTransport`.
pub struct QuicTransport {
    _endpoint: Option<Endpoint>,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    seq: u64,
    epoch: u32,
}

impl QuicTransport {
    pub async fn connect(
        addr: SocketAddr,
        server_name: &str,
        trusted_cert_der: &[u8],
    ) -> Result<Self, NetError> {
        let tls = build_client_tls_config(trusted_cert_der, vec![ZEP_QUIC_ALPN.to_vec()])?;
        let quic_tls = QuicClientConfig::try_from(tls)
            .map_err(|e| NetError::Transport(format!("quic client tls: {e}")))?;
        let client_cfg = ClientConfig::new(Arc::new(quic_tls));

        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut endpoint = Endpoint::client(bind_addr)
            .map_err(|e| NetError::Transport(format!("quic client bind: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(addr, server_name)
            .map_err(|e| NetError::Transport(format!("quic connect start: {e}")))?
            .await
            .map_err(|e| NetError::Transport(format!("quic connect: {e}")))?;

        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(format!("quic open_bi: {e}")))?;

        Ok(Self {
            _endpoint: Some(endpoint),
            conn,
            send,
            recv,
            seq: 0,
            epoch: 1,
        })
    }

    /// Opens an additional 1:1 multiplexed QUIC bidirectional stream on the same connection.
    pub async fn open_stream(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(format!("quic open_bi: {e}")))
    }
}

impl ZepTransport for QuicTransport {
    fn transport_name(&self) -> &'static str {
        "zep+quic://"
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
        Box::pin(async move {
            let hdr_bytes = header.encode();
            self.send
                .write_all(&hdr_bytes)
                .await
                .map_err(|e| NetError::Transport(format!("quic write hdr: {e}")))?;
            if !payload.is_empty() {
                self.send
                    .write_all(payload)
                    .await
                    .map_err(|e| NetError::Transport(format!("quic write payload: {e}")))?;
            }
            Ok(())
        })
    }

    fn recv_frame(&mut self) -> BoxFuture<'_, Result<ZepFrame, NetError>> {
        Box::pin(async move {
            let mut hdr_buf = [0u8; HEADER_SIZE];
            match self.recv.read_exact(&mut hdr_buf).await {
                Ok(()) => {}
                Err(quinn::ReadExactError::FinishedEarly(_)) => return Err(NetError::Closed),
                Err(e) => return Err(NetError::Transport(format!("quic read hdr: {e}"))),
            }
            let header = FrameHeader::decode(&hdr_buf)?;
            let mut payload = vec![0u8; header.payload_len as usize];
            if !payload.is_empty() {
                self.recv
                    .read_exact(&mut payload)
                    .await
                    .map_err(|e| NetError::Transport(format!("quic read payload: {e}")))?;
            }
            Ok(ZepFrame { header, payload })
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            let _ = self.send.finish();
            let _ = self.send.stopped().await;
            Ok(())
        })
    }
}
