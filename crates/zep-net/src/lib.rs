#![forbid(unsafe_code)]

//! Phase 5 Remote & Unified Transport Layer for ZEP:
//! - `ZepTransport`: Transport-agnostic async trait carrying identical 32B-header ZEP frames.
//! - `shm`: Local shared-memory transport (`zep+shm://`).
//! - `quic`: Remote QUIC transport (`zep+quic://`, 1:1 stream mapping over TLS 1.3 via `quinn`).
//! - `ws`: Binary WebSocket-over-TLS 1.3 fallback (`zep+wss://`, Cloudflare/HTTP-proxy friendly).

pub mod client;
pub mod discovery;
pub mod quic;
pub mod shm;
pub mod tls;
pub mod ws;

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use zep_wire::{ErrorCode, FrameHeader, Lane, Opcode};

pub use client::{exchange_token_http, fetch_well_known, parse_zep_uri, ParsedZepUri, ZepClient};

pub use discovery::{
    decode_hex32, decode_hex_vec, default_services_dir, discover_local_services, hex_encode,
    write_local_descriptor, AuthDiscovery, LocalServiceDescriptor, TokenExchangeRequest,
    TokenExchangeResponse, TransportEndpoint, ZepDiscoveryManifest, TOKEN_EXCHANGE_PATH,
    WELL_KNOWN_PATH,
};
pub use quic::{NoiseIkStrikeRegister, QuicClientEndpoint, QuicServer, QuicTransport};
pub use shm::ShmTransport;
pub use tls::{
    build_client_tls_config, build_client_tls_config_webpki, build_server_tls_config,
    build_server_tls_config_with_0rtt, generate_self_signed_localhost, SelfSignedCert,
    MAX_0RTT_EARLY_DATA_BYTES,
};
pub use ws::{WsServer, WsTransport};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZepFrame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub enum NetError {
    Closed,
    Wire(ErrorCode),
    Io(io::Error),
    Transport(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "transport closed"),
            Self::Wire(code) => write!(f, "wire error: {code}"),
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
        }
    }
}

impl std::error::Error for NetError {}

impl From<io::Error> for NetError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ErrorCode> for NetError {
    fn from(code: ErrorCode) -> Self {
        Self::Wire(code)
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Unified transport-agnostic trait for `zep+shm://`, `zep+quic://`, and `zep+wss://`.
pub trait ZepTransport: Send {
    fn transport_name(&self) -> &'static str;
    fn next_seq(&mut self) -> u64;
    fn epoch(&self) -> u32;
    fn send_raw_frame<'a>(
        &'a mut self,
        header: &'a FrameHeader,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), NetError>>;
    fn recv_frame(&mut self) -> BoxFuture<'_, Result<ZepFrame, NetError>>;

    /// Gracefully flushes outbound frames and signals stream EOF before teardown.
    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async { Ok(()) })
    }

    /// Convenience helper that allocates the next monotonic `seq`, builds the 32B `FrameHeader`,
    /// and transmits the frame over the underlying transport.
    fn send_frame<'a>(
        &'a mut self,
        opcode: Opcode,
        flags: u8,
        lane: Lane,
        stream_id: u32,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<u64, NetError>> {
        Box::pin(async move {
            let seq = self.next_seq();
            let hdr = FrameHeader::new(
                opcode,
                flags,
                lane,
                stream_id,
                payload.len() as u32,
                seq,
                self.epoch(),
            );
            self.send_raw_frame(&hdr, payload).await?;
            Ok(seq)
        })
    }
}
