#![forbid(unsafe_code)]

use crate::tls::{
    build_client_tls_config, build_client_tls_config_webpki, build_server_tls_config,
    build_server_tls_config_with_0rtt, SelfSignedCert,
};
use crate::{BoxFuture, NetError, ZepFrame, ZepTransport};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, Incoming, RecvStream, SendStream, ServerConfig};
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use zep_wire::{ErrorCode, FrameHeader, HEADER_SIZE};

const ZEP_QUIC_ALPN: &[u8] = b"zep/1";

type StrikeState = (HashSet<[u8; 32]>, VecDeque<[u8; 32]>);

/// Bounded anti-replay strike register for `Noise_IK` initiator ephemeral public keys.
/// Prevents replayed QUIC 0-RTT or network-level `Opcode::Hello` handshakes from executing twice.
#[derive(Debug)]
pub struct NoiseIkStrikeRegister {
    cap: usize,
    inner: Mutex<StrikeState>,
}

impl Default for NoiseIkStrikeRegister {
    fn default() -> Self {
        Self::new(8192)
    }
}

impl NoiseIkStrikeRegister {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(64),
            inner: Mutex::new((HashSet::new(), VecDeque::new())),
        }
    }

    /// Read-only replay check without mutating or evicting existing entries.
    /// Call before AEAD verification so unauthenticated garbage cannot evict valid keys.
    pub fn contains(&self, ephemeral_pub: &[u8; 32]) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.contains(ephemeral_pub)
    }

    /// Returns `true` if the 32-byte initiator ephemeral key is fresh (and records it),
    /// or `false` if it was already seen (replay!).
    pub fn check_and_record(&self, ephemeral_pub: [u8; 32]) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (set, order) = &mut *guard;
        if set.contains(&ephemeral_pub) {
            return false;
        }
        while set.len() >= self.cap {
            if let Some(old) = order.pop_front() {
                set.remove(&old);
            } else {
                break;
            }
        }
        set.insert(ephemeral_pub);
        order.push_back(ephemeral_pub);
        true
    }
}

fn client_bind_addr_for(target: SocketAddr) -> SocketAddr {
    match target.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

/// Remote `zep+quic://` server mapping each ZEP session/stream 1:1 onto QUIC bidirectional streams.
pub struct QuicServer {
    endpoint: Endpoint,
}

impl QuicServer {
    /// Binds a `zep+quic://` server with 0-RTT disabled by default (strict replay safety).
    pub fn bind(addr: SocketAddr, cert: &SelfSignedCert) -> Result<Self, NetError> {
        let tls = build_server_tls_config(cert, vec![ZEP_QUIC_ALPN.to_vec()])?;
        Self::bind_with_tls(addr, tls)
    }

    /// Binds a `zep+quic://` server with TLS 1.3 0-RTT early data enabled (RFC 9001).
    /// Callers MUST pair this with [`NoiseIkStrikeRegister`] on `Opcode::Hello`.
    pub fn bind_0rtt(addr: SocketAddr, cert: &SelfSignedCert) -> Result<Self, NetError> {
        let tls = build_server_tls_config_with_0rtt(cert, vec![ZEP_QUIC_ALPN.to_vec()], true)?;
        Self::bind_with_tls(addr, tls)
    }

    fn bind_with_tls(addr: SocketAddr, tls: Arc<rustls::ServerConfig>) -> Result<Self, NetError> {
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

    /// Non-blocking accept stage: returns the raw `quinn::Incoming` immediately so servers can
    /// spawn TLS/QUIC handshakes & `accept_bi` per-connection with timeouts (no HoL blocking).
    pub async fn accept_incoming(&self) -> Option<Incoming> {
        self.endpoint.accept().await
    }

    /// Completes the QUIC handshake (including bounded 0-RTT if configured) and accepts the
    /// primary bidirectional ZEP stream. Designed to run inside a per-connection task with timeout.
    pub async fn finish_accept(incoming: Incoming) -> Result<QuicTransport, NetError> {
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

    /// Convenience helper accepting the next inbound QUIC connection inline.
    pub async fn accept(&self) -> Result<QuicTransport, NetError> {
        let incoming = self.accept_incoming().await.ok_or(NetError::Closed)?;
        Self::finish_accept(incoming).await
    }
}

/// Reusable `zep+quic://` client endpoint holding TLS 1.3 session tickets for true 0-RTT reconnect.
pub struct QuicClientEndpoint {
    endpoint: Endpoint,
}

impl QuicClientEndpoint {
    /// Creates an IPv4 (`0.0.0.0:0`) QUIC client endpoint trusting `trusted_cert_der`
    /// (works for both loopback and WAN IPv4 targets).
    pub fn new(trusted_cert_der: &[u8]) -> Result<Self, NetError> {
        Self::new_with_bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            trusted_cert_der,
        )
    }

    /// Creates a QUIC client endpoint matching the IP family of `target_addr` (`0.0.0.0:0` or `[::]:0`).
    pub fn new_for_addr(
        target_addr: SocketAddr,
        trusted_cert_der: &[u8],
    ) -> Result<Self, NetError> {
        Self::new_with_bind(client_bind_addr_for(target_addr), trusted_cert_der)
    }

    /// Creates a QUIC client endpoint trusting Mozilla WebPKI root CAs for WAN TLS endpoints.
    pub fn new_webpki(target_addr: SocketAddr) -> Result<Self, NetError> {
        let tls = build_client_tls_config_webpki(vec![ZEP_QUIC_ALPN.to_vec()])?;
        let quic_tls = QuicClientConfig::try_from(tls)
            .map_err(|e| NetError::Transport(format!("quic client tls: {e}")))?;
        let client_cfg = ClientConfig::new(Arc::new(quic_tls));
        let mut endpoint = Endpoint::client(client_bind_addr_for(target_addr))
            .map_err(|e| NetError::Transport(format!("quic client bind: {e}")))?;
        endpoint.set_default_client_config(client_cfg);
        Ok(Self { endpoint })
    }

    fn new_with_bind(bind_addr: SocketAddr, trusted_cert_der: &[u8]) -> Result<Self, NetError> {
        let tls = build_client_tls_config(trusted_cert_der, vec![ZEP_QUIC_ALPN.to_vec()])?;
        let quic_tls = QuicClientConfig::try_from(tls)
            .map_err(|e| NetError::Transport(format!("quic client tls: {e}")))?;
        let client_cfg = ClientConfig::new(Arc::new(quic_tls));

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
        Self::connect_with_tls(addr, server_name, tls).await
    }

    /// Connects to a WAN `zep+quic://` server validating certificates against Mozilla WebPKI roots.
    pub async fn connect_webpki(addr: SocketAddr, server_name: &str) -> Result<Self, NetError> {
        let tls = build_client_tls_config_webpki(vec![ZEP_QUIC_ALPN.to_vec()])?;
        Self::connect_with_tls(addr, server_name, tls).await
    }

    async fn connect_with_tls(
        addr: SocketAddr,
        server_name: &str,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self, NetError> {
        let quic_tls = QuicClientConfig::try_from(tls)
            .map_err(|e| NetError::Transport(format!("quic client tls: {e}")))?;
        let client_cfg = ClientConfig::new(Arc::new(quic_tls));

        let bind_addr = client_bind_addr_for(addr);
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
            if header.payload_len as usize != payload.len() {
                return Err(NetError::Wire(ErrorCode::DecodeError));
            }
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
