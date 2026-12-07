#![forbid(unsafe_code)]

use crate::tls::{
    build_client_tls_config, build_client_tls_config_webpki, build_server_tls_config,
    SelfSignedCert,
};
use crate::{BoxFuture, NetError, ZepFrame, ZepTransport};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use zep_wire::{ErrorCode, FrameHeader, HEADER_SIZE, MAX_FRAME_PAYLOAD};

fn zep_ws_config() -> WebSocketConfig {
    let max_frame = HEADER_SIZE + MAX_FRAME_PAYLOAD as usize;
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(max_frame);
    cfg.max_frame_size = Some(max_frame);
    cfg
}

/// Binary WebSocket-over-TLS 1.3 (`zep+wss://`) server for HTTP-only reverse proxies & Cloudflare tunnels.
pub struct WsServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

impl WsServer {
    pub async fn bind(addr: SocketAddr, cert: &SelfSignedCert) -> Result<Self, NetError> {
        let tls = build_server_tls_config(cert, vec![b"http/1.1".to_vec()])?;
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(tls),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.listener.local_addr().map_err(NetError::Io)
    }

    /// Non-blocking TCP accept stage so servers can run TLS + WebSocket upgrade inside a
    /// per-connection spawned task with timeout (no Head-of-Line blocking).
    pub async fn accept_tcp(&self) -> Result<(TcpStream, TlsAcceptor), NetError> {
        let (tcp, _) = self.listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        Ok((tcp, self.acceptor.clone()))
    }

    /// Completes TLS 1.3 + WebSocket upgrade with ZEP frame-size caps enforced.
    pub async fn handshake_ws(
        acceptor: TlsAcceptor,
        tcp: TcpStream,
    ) -> Result<WsTransport, NetError> {
        let tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| NetError::Transport(format!("wss tls accept: {e}")))?;
        let ws = tokio_tungstenite::accept_async_with_config(
            TlsStream::Server(tls),
            Some(zep_ws_config()),
        )
        .await
        .map_err(|e| NetError::Transport(format!("wss upgrade: {e}")))?;
        Ok(WsTransport {
            ws,
            seq: 0,
            epoch: 1,
        })
    }

    pub async fn accept(&self) -> Result<WsTransport, NetError> {
        let (tcp, acceptor) = self.accept_tcp().await?;
        Self::handshake_ws(acceptor, tcp).await
    }
}

/// Binary WebSocket-over-TLS 1.3 (`zep+wss://`) transport implementing `ZepTransport`.
pub struct WsTransport {
    ws: WebSocketStream<TlsStream<TcpStream>>,
    seq: u64,
    epoch: u32,
}

impl WsTransport {
    pub async fn connect(
        addr: SocketAddr,
        server_name: &str,
        trusted_cert_der: &[u8],
    ) -> Result<Self, NetError> {
        Self::connect_with_path(addr, server_name, "/zep", trusted_cert_der).await
    }

    pub async fn connect_with_path(
        addr: SocketAddr,
        server_name: &str,
        path: &str,
        trusted_cert_der: &[u8],
    ) -> Result<Self, NetError> {
        let tls_cfg = build_client_tls_config(trusted_cert_der, vec![b"http/1.1".to_vec()])?;
        Self::connect_with_tls(addr, server_name, path, tls_cfg).await
    }

    /// Connects to a WAN `zep+wss://` server validating certificates against Mozilla WebPKI roots.
    pub async fn connect_webpki(
        addr: SocketAddr,
        server_name: &str,
        path: &str,
    ) -> Result<Self, NetError> {
        let tls_cfg = build_client_tls_config_webpki(vec![b"http/1.1".to_vec()])?;
        Self::connect_with_tls(addr, server_name, path, tls_cfg).await
    }

    async fn connect_with_tls(
        addr: SocketAddr,
        server_name: &str,
        path: &str,
        tls_cfg: Arc<rustls::ClientConfig>,
    ) -> Result<Self, NetError> {
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let domain = ServerName::try_from(server_name.to_owned())
            .map_err(|e| NetError::Transport(format!("invalid server name: {e}")))?;
        let tls = connector
            .connect(domain, tcp)
            .await
            .map_err(|e| NetError::Transport(format!("wss tls connect: {e}")))?;

        let norm_path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let host_fmt = if server_name.contains(':') && !server_name.starts_with('[') {
            format!("[{server_name}]")
        } else {
            server_name.to_owned()
        };
        let url = format!("wss://{host_fmt}:{}{norm_path}", addr.port());
        let (ws, _resp) = tokio_tungstenite::client_async_with_config(
            url,
            TlsStream::Client(tls),
            Some(zep_ws_config()),
        )
        .await
        .map_err(|e| NetError::Transport(format!("wss handshake: {e}")))?;

        Ok(Self {
            ws,
            seq: 0,
            epoch: 1,
        })
    }
}

impl ZepTransport for WsTransport {
    fn transport_name(&self) -> &'static str {
        "zep+wss://"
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
            let mut raw = Vec::with_capacity(HEADER_SIZE + payload.len());
            raw.extend_from_slice(&header.encode());
            raw.extend_from_slice(payload);
            self.ws
                .send(Message::Binary(raw.into()))
                .await
                .map_err(|e| NetError::Transport(format!("wss send: {e}")))?;
            Ok(())
        })
    }

    fn recv_frame(&mut self) -> BoxFuture<'_, Result<ZepFrame, NetError>> {
        Box::pin(async move {
            loop {
                match self.ws.next().await {
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() < HEADER_SIZE {
                            return Err(NetError::Wire(ErrorCode::DecodeError));
                        }
                        let mut hdr_buf = [0u8; HEADER_SIZE];
                        hdr_buf.copy_from_slice(&bytes[..HEADER_SIZE]);
                        let header = FrameHeader::decode(&hdr_buf)?;
                        if bytes.len() != HEADER_SIZE + header.payload_len as usize {
                            return Err(NetError::Wire(ErrorCode::DecodeError));
                        }
                        let payload = bytes[HEADER_SIZE..].to_vec();
                        return Ok(ZepFrame { header, payload });
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    Some(Ok(Message::Close(_))) | None => return Err(NetError::Closed),
                    Some(Ok(_)) => return Err(NetError::Wire(ErrorCode::DecodeError)),
                    Some(Err(e)) => return Err(NetError::Transport(format!("wss recv: {e}"))),
                }
            }
        })
    }
}
