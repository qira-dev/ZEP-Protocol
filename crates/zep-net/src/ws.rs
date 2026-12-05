#![forbid(unsafe_code)]

use crate::tls::{build_client_tls_config, build_server_tls_config, SelfSignedCert};
use crate::{BoxFuture, NetError, ZepFrame, ZepTransport};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use zep_wire::{ErrorCode, FrameHeader, HEADER_SIZE};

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

    pub async fn accept(&self) -> Result<WsTransport, NetError> {
        let (tcp, _) = self.listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let tls = self
            .acceptor
            .accept(tcp)
            .await
            .map_err(|e| NetError::Transport(format!("wss tls accept: {e}")))?;
        let ws = tokio_tungstenite::accept_async(TlsStream::Server(tls))
            .await
            .map_err(|e| NetError::Transport(format!("wss upgrade: {e}")))?;
        Ok(WsTransport {
            ws,
            seq: 0,
            epoch: 1,
        })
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
        let tls_cfg = build_client_tls_config(trusted_cert_der, vec![b"http/1.1".to_vec()])?;
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let domain = ServerName::try_from(server_name.to_owned())
            .map_err(|e| NetError::Transport(format!("invalid server name: {e}")))?;
        let tls = connector
            .connect(domain, tcp)
            .await
            .map_err(|e| NetError::Transport(format!("wss tls connect: {e}")))?;

        let url = format!("wss://{server_name}:{}/zep", addr.port());
        let (ws, _resp) = tokio_tungstenite::client_async(url, TlsStream::Client(tls))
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
