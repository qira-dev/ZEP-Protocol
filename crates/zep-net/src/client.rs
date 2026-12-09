#![forbid(unsafe_code)]

//! Unified Remote ZEP v7.0.1 Client (`ZepClient`) & Hardened HTTP/HTTPS Discovery Helpers.
//!
//! - [`fetch_well_known`] and [`exchange_token_http`] speak strict HTTP/1.1 over TCP or
//!   **TLS 1.3** (`https://`, validated via Mozilla WebPKI roots or an explicit pinned DER cert),
//!   with IPv6 host support, timeouts, bounded headers/bodies, and Ed25519 manifest verification.
//! - [`ZepClient`] speaks authenticated `Noise_IK` E2EE + `ZPOP` Proof-of-Possession +
//!   `ZEP-Canon` over any [`ZepTransport`] (`zep+quic://`, `zep+wss://`, and Linux `zep+shm://`).

use crate::discovery::{
    TokenExchangeRequest, TokenExchangeResponse, ZepDiscoveryManifest, TOKEN_EXCHANGE_PATH,
    WELL_KNOWN_PATH,
};
use crate::quic::QuicTransport;
use crate::tls::{build_client_tls_config, build_client_tls_config_webpki};
use crate::ws::WsTransport;
use crate::{NetError, ZepFrame, ZepTransport};
use rustls::pki_types::ServerName;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zep_sec::{
    encode_auth_with_pop, AuthorityKeypair, CapabilityToken, NoiseHandshake, NoiseSession,
    StaticKeypair,
};
use zep_wire::{
    flags, ApprovalReqPayload, ApprovalRespPayload, CapIndexPayload, CapSchemaResponse, DagStep,
    ErrorCode, ErrorPayload, EventPayload, ExecDagRequest, ExecRequest, Lane, Opcode,
    ResultPayload, ResumePayload, SubscribePayload, WindowUpdatePayload, MAX_FRAME_PAYLOAD,
};

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_MAX_HEADER_BYTES: usize = 64 * 1024;
const HTTP_MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpUrl {
    is_https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, NetError> {
    let trimmed = url.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(NetError::Transport(
            "URL must not contain control characters".into(),
        ));
    }
    let (is_https, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(NetError::Transport(format!(
            "unsupported URL scheme (expected http:// or https://): '{trimmed}'"
        )));
    };

    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(NetError::Transport("invalid URL authority".into()));
    }

    let (host, port) = split_host_port(authority, default_port)?;
    let path = if path_raw.is_empty() {
        "/".to_owned()
    } else {
        path_raw.to_owned()
    };

    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        path,
    })
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), NetError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| NetError::Transport("unclosed IPv6 bracket in URI".into()))?;
        let host = after_open[..close].to_owned();
        if host.is_empty() {
            return Err(NetError::Transport("empty IPv6 host in URI".into()));
        }
        let remainder = &after_open[close + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(p_str) = remainder.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| NetError::Transport("invalid port in URI".into()))?
        } else {
            return Err(NetError::Transport(
                "unexpected characters after IPv6 literal".into(),
            ));
        };
        Ok((host, port))
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(NetError::Transport(
                "bare IPv6 address must be wrapped in brackets".into(),
            ));
        }
        let port = p_str
            .parse::<u16>()
            .map_err(|_| NetError::Transport("invalid port in URI".into()))?;
        Ok((h.to_owned(), port))
    } else {
        Ok((authority.to_owned(), default_port))
    }
}

fn format_host_header(host: &str, port: u16, is_https: bool) -> String {
    let default_port = if is_https { 443 } else { 80 };
    let bracketed = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

fn append_endpoint_path(base_path: &str, endpoint_suffix: &str) -> String {
    let clean_base = base_path.trim_end_matches('/');
    if clean_base.ends_with(endpoint_suffix) {
        clean_base.to_owned()
    } else if clean_base.is_empty() {
        endpoint_suffix.to_owned()
    } else {
        format!("{clean_base}{endpoint_suffix}")
    }
}

async fn read_http_response<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u16, Vec<u8>), NetError> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= HTTP_MAX_HEADER_BYTES {
            return Err(NetError::Transport(
                "HTTP response headers too large".into(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(NetError::Transport(
                "EOF before end of HTTP response headers".into(),
            ));
        }
        let room = HTTP_MAX_HEADER_BYTES - raw.len();
        raw.extend_from_slice(&tmp[..n.min(room)]);
        if n > room {
            return Err(NetError::Transport(
                "HTTP response headers too large".into(),
            ));
        }
    };

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| NetError::Transport("non-UTF8 HTTP response headers".into()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| NetError::Transport("empty HTTP response".into()))?;
    let mut status_parts = status_line.split_whitespace();
    let http_ver = status_parts.next().unwrap_or("");
    if !http_ver.starts_with("HTTP/1.") {
        return Err(NetError::Transport(format!(
            "unexpected HTTP version: '{http_ver}'"
        )));
    }
    let status: u16 = status_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NetError::Transport(format!("invalid HTTP status line: '{status_line}'")))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                let parsed: usize = val
                    .parse()
                    .map_err(|_| NetError::Transport("invalid Content-Length".into()))?;
                if parsed > HTTP_MAX_BODY_BYTES {
                    return Err(NetError::Transport(
                        "HTTP response body exceeds 1 MiB".into(),
                    ));
                }
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let mut tail = raw[header_end + 4..].to_vec();
    let body = if chunked {
        decode_chunked_bounded(stream, tail).await?
    } else if let Some(cl) = content_length {
        if tail.len() > cl {
            tail.truncate(cl);
        }
        while tail.len() < cl {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(NetError::Transport(
                    "truncated HTTP response body before Content-Length".into(),
                ));
            }
            let need = cl - tail.len();
            tail.extend_from_slice(&tmp[..n.min(need)]);
        }
        tail
    } else {
        loop {
            if tail.len() >= HTTP_MAX_BODY_BYTES {
                return Err(NetError::Transport(
                    "HTTP response body exceeds 1 MiB".into(),
                ));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            let room = HTTP_MAX_BODY_BYTES - tail.len();
            tail.extend_from_slice(&tmp[..n.min(room)]);
            if n > room {
                return Err(NetError::Transport(
                    "HTTP response body exceeds 1 MiB".into(),
                ));
            }
        }
        tail
    };

    Ok((status, body))
}

async fn decode_chunked_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
) -> Result<Vec<u8>, NetError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let crlf = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 256 {
                return Err(NetError::Transport("chunk header line too long".into()));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(NetError::Transport("truncated chunked header".into()));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..crlf])
            .map_err(|_| NetError::Transport("non-UTF8 chunk size".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| NetError::Transport(format!("invalid chunk size '{size_hex}'")))?;
        buf.drain(..crlf + 2);

        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > HTTP_MAX_BODY_BYTES {
            return Err(NetError::Transport(
                "chunked HTTP response exceeds 1 MiB".into(),
            ));
        }

        while buf.len() < chunk_len + 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(NetError::Transport("truncated chunked body".into()));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(NetError::Transport("missing CRLF after chunk".into()));
        }
        out.extend_from_slice(&buf[..chunk_len]);
        buf.drain(..chunk_len + 2);
    }
}

async fn send_and_recv_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    path: &str,
    host_header: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), NetError> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            b.len()
        ));
        stream.write_all(req.as_bytes()).await?;
        stream.write_all(b).await?;
    } else {
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;
    }
    stream.flush().await?;
    read_http_response(stream).await
}

async fn http_json_request(
    method: &str,
    base_url: &str,
    endpoint_suffix: &str,
    body: Option<&[u8]>,
    pinned_cert_der: Option<&[u8]>,
) -> Result<String, NetError> {
    let parsed = parse_http_url(base_url)?;
    let path = append_endpoint_path(&parsed.path, endpoint_suffix);
    let host_header = format_host_header(&parsed.host, parsed.port, parsed.is_https);

    let fut = async {
        let tcp = tokio::time::timeout(
            HTTP_CONNECT_TIMEOUT,
            TcpStream::connect((parsed.host.as_str(), parsed.port)),
        )
        .await
        .map_err(|_| NetError::Transport("HTTP connect timed out".into()))??;
        let _ = tcp.set_nodelay(true);

        let (status, resp_bytes) = if parsed.is_https {
            let tls_cfg = match pinned_cert_der {
                Some(der) => build_client_tls_config(der, vec![b"http/1.1".to_vec()])?,
                None => build_client_tls_config_webpki(vec![b"http/1.1".to_vec()])?,
            };
            let sni_host = if pinned_cert_der.is_some()
                && (parsed.host == "127.0.0.1" || parsed.host == "::1")
            {
                "localhost".to_owned()
            } else {
                parsed.host.clone()
            };
            let domain = ServerName::try_from(sni_host)
                .map_err(|e| NetError::Transport(format!("invalid TLS server name: {e}")))?;
            let connector = TlsConnector::from(tls_cfg);
            let mut tls = connector
                .connect(domain, tcp)
                .await
                .map_err(|e| NetError::Transport(format!("HTTPS TLS 1.3 handshake failed: {e}")))?;
            send_and_recv_http(&mut tls, method, &path, &host_header, body).await?
        } else {
            let mut tcp = tcp;
            send_and_recv_http(&mut tcp, method, &path, &host_header, body).await?
        };

        let text = String::from_utf8(resp_bytes)
            .map_err(|_| NetError::Transport("HTTP response body is not valid UTF-8".into()))?;
        if !(200..300).contains(&status) {
            return Err(NetError::Transport(format!(
                "HTTP {status} from {method} {path}: {text}"
            )));
        }
        Ok(text)
    };

    tokio::time::timeout(HTTP_REQUEST_TIMEOUT, fut)
        .await
        .map_err(|_| NetError::Transport("HTTP request timed out".into()))?
}

/// Fetches and validates `GET /.well-known/zep.json` over `http://` or TLS 1.3 `https://`.
/// Automatically verifies the detached Ed25519 manifest signature when present.
pub async fn fetch_well_known(
    base_url: &str,
    pinned_cert_der: Option<&[u8]>,
) -> Result<ZepDiscoveryManifest, NetError> {
    let raw = http_json_request("GET", base_url, WELL_KNOWN_PATH, None, pinned_cert_der).await?;
    ZepDiscoveryManifest::from_json(&raw)
}

/// Exchanges an owner grant or OAuth credential at `POST /zep/token` over `http://` or TLS 1.3 `https://`.
pub async fn exchange_token_http(
    base_url: &str,
    req: &TokenExchangeRequest,
    pinned_cert_der: Option<&[u8]>,
) -> Result<TokenExchangeResponse, NetError> {
    let body = serde_json::to_vec(req)
        .map_err(|e| NetError::Transport(format!("serialize token request: {e}")))?;
    let raw = http_json_request(
        "POST",
        base_url,
        TOKEN_EXCHANGE_PATH,
        Some(&body),
        pinned_cert_der,
    )
    .await?;
    serde_json::from_str(&raw)
        .map_err(|e| NetError::Transport(format!("parse token response: {e}")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedZepUri {
    Quic {
        host: String,
        port: u16,
    },
    Wss {
        host: String,
        port: u16,
        path: String,
    },
    Shm {
        socket_path: String,
    },
}

pub fn parse_zep_uri(uri: &str) -> Result<ParsedZepUri, NetError> {
    let trimmed = uri.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(NetError::Transport(
            "ZEP URI must not contain control characters".into(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("zep+quic://") {
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = split_host_port(authority, 4433)?;
        Ok(ParsedZepUri::Quic { host, port })
    } else if let Some(rest) = trimmed.strip_prefix("zep+wss://") {
        let (authority, path_raw) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/zep"),
        };
        let (host, port) = split_host_port(authority, 443)?;
        Ok(ParsedZepUri::Wss {
            host,
            port,
            path: path_raw.to_owned(),
        })
    } else if let Some(rest) = trimmed.strip_prefix("zep+shm://") {
        if rest.is_empty() {
            return Err(NetError::Transport("empty zep+shm:// socket path".into()));
        }
        Ok(ParsedZepUri::Shm {
            socket_path: rest.to_owned(),
        })
    } else {
        Err(NetError::Transport(format!(
            "unsupported ZEP transport URI '{trimmed}' (expected zep+quic://, zep+wss://, or zep+shm://)"
        )))
    }
}

/// High-level authenticated ZEP v7.0.1 client speaking `Noise_IK` E2EE + `ZPOP` PoP + `ZEP-Canon`
/// uniformly over `zep+quic://`, `zep+wss://`, or Linux `zep+shm://`.
pub struct ZepClient {
    transport: Box<dyn ZepTransport>,
    noise: NoiseSession,
    next_stream_id: u32,
}

impl ZepClient {
    /// Connects to a `zep+quic://`, `zep+wss://`, or (Linux) `zep+shm://` endpoint, performs the
    /// `Noise_IK` handshake pinned to `server_noise_pub`, and authenticates with `ZPOP` PoP.
    ///
    /// When `pinned_cert_der` is `None`, remote TLS 1.3 transports validate certificates strictly
    /// against Mozilla WebPKI root CAs.
    pub async fn connect_uri(
        uri: &str,
        server_noise_pub: [u8; 32],
        holder_kp: &AuthorityKeypair,
        token_bytes: &[u8],
        pinned_cert_der: Option<&[u8]>,
    ) -> Result<Self, NetError> {
        let transport: Box<dyn ZepTransport> = match parse_zep_uri(uri)? {
            ParsedZepUri::Quic { host, port } => {
                let addr = tokio::net::lookup_host((host.as_str(), port))
                    .await?
                    .next()
                    .ok_or_else(|| {
                        NetError::Transport(format!("failed to resolve QUIC host '{host}:{port}'"))
                    })?;
                let sni = if pinned_cert_der.is_some() && (host == "127.0.0.1" || host == "::1") {
                    "localhost"
                } else {
                    host.as_str()
                };
                let t = match pinned_cert_der {
                    Some(der) => QuicTransport::connect(addr, sni, der).await?,
                    None => QuicTransport::connect_webpki(addr, sni).await?,
                };
                Box::new(t)
            }
            ParsedZepUri::Wss { host, port, path } => {
                let addr = tokio::net::lookup_host((host.as_str(), port))
                    .await?
                    .next()
                    .ok_or_else(|| {
                        NetError::Transport(format!("failed to resolve WSS host '{host}:{port}'"))
                    })?;
                let sni = if pinned_cert_der.is_some() && (host == "127.0.0.1" || host == "::1") {
                    "localhost"
                } else {
                    host.as_str()
                };
                let t = match pinned_cert_der {
                    Some(der) => WsTransport::connect_with_path(addr, sni, &path, der).await?,
                    None => WsTransport::connect_webpki(addr, sni, &path).await?,
                };
                Box::new(t)
            }
            ParsedZepUri::Shm { socket_path } => {
                #[cfg(target_os = "linux")]
                {
                    let sock = socket_path;
                    let ch = tokio::task::spawn_blocking(
                        move || -> Result<zep_shm::ShmChannel, NetError> {
                            let stream = std::os::unix::net::UnixStream::connect(&sock)?;
                            zep_shm::ShmChannel::connect_over_unix(&stream, 1)
                                .map_err(|e| NetError::Transport(format!("zep+shm connect: {e}")))
                        },
                    )
                    .await
                    .map_err(|e| NetError::Transport(format!("shm connect join: {e}")))??;
                    Box::new(crate::ShmTransport::new(ch))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = socket_path;
                    return Err(NetError::Transport(
                        "zep+shm:// Unix socket bootstrap is supported on Linux".into(),
                    ));
                }
            }
        };

        Self::connect_transport(transport, server_noise_pub, holder_kp, token_bytes).await
    }

    /// Performs `Noise_IK` E2EE handshake + mandatory `ZPOP` Ed25519 Proof-of-Possession over
    /// an already connected [`ZepTransport`].
    pub async fn connect_transport(
        mut transport: Box<dyn ZepTransport>,
        server_noise_pub: [u8; 32],
        holder_kp: &AuthorityKeypair,
        token_bytes: &[u8],
    ) -> Result<Self, NetError> {
        let cli_noise_kp = StaticKeypair::generate();
        let mut hs = NoiseHandshake::new_ik_initiator(cli_noise_kp, server_noise_pub, b"ZEP/1");
        let client_caps = zep_wire::HelloCapabilitiesPayload {
            wire_version: zep_wire::ZEP_VERSION,
            codec_mask: 0x03, // Canon + rkyv
            cipher_suite: zep_wire::CipherSuite::NoiseIkX25519ChaChaPolyBlake3,
            capabilities: zep_wire::hello_caps::TLV_EXTENSIONS
                | zep_wire::hello_caps::ZSTD_COMPRESSION
                | zep_wire::hello_caps::CAP_INDEX_PAGINATION
                | zep_wire::hello_caps::STREAM_FSM
                | zep_wire::hello_caps::GRACEFUL_DRAIN,
            extensions: Vec::new(),
        };
        let hello_msg = hs
            .write_message(&client_caps.encode_canon())
            .map_err(|e| NetError::Wire(e.to_wire_code()))?;
        transport
            .send_frame(
                Opcode::Hello,
                flags::END_STREAM | flags::E2EE | flags::CODEC_CANON,
                Lane::Control,
                0,
                &hello_msg,
            )
            .await?;

        let hello_resp = transport.recv_frame().await?;
        if hello_resp.header.opcode == Opcode::Error {
            return Err(parse_error_frame(&hello_resp.payload));
        }
        if hello_resp.header.opcode != Opcode::Hello {
            return Err(NetError::Wire(ErrorCode::InvalidState));
        }
        let server_hello_pt = hs
            .read_message(&hello_resp.payload)
            .map_err(|e| NetError::Wire(e.to_wire_code()))?;
        if !server_hello_pt.is_empty() && server_hello_pt != b"ZEP/4-IK-OK" {
            let server_caps = zep_wire::HelloCapabilitiesPayload::decode_canon(&server_hello_pt)
                .map_err(NetError::Wire)?;
            zep_wire::validate_tlv_extensions(&server_caps.extensions, &[])
                .map_err(NetError::Wire)?;
            client_caps
                .negotiate(&server_caps)
                .map_err(NetError::Wire)?;
        }
        let mut noise = hs
            .into_transport()
            .map_err(|e| NetError::Wire(e.to_wire_code()))?;

        // Authenticate with ZPOP Proof-of-Possession bound to this Noise handshake_hash.
        let parsed_tok =
            CapabilityToken::decode(token_bytes).map_err(|e| NetError::Wire(e.to_wire_code()))?;
        let auth_payload = encode_auth_with_pop(
            token_bytes,
            holder_kp,
            &noise.handshake_hash(),
            parsed_tok.token_id,
        );
        let seq = transport.next_seq();
        let epoch = transport.epoch();
        let (ah, act) = noise
            .seal_frame(
                Opcode::Auth,
                flags::END_STREAM,
                Lane::Control,
                0,
                seq,
                epoch,
                &auth_payload,
            )
            .map_err(|e| NetError::Wire(e.to_wire_code()))?;
        transport.send_raw_frame(&ah, &act).await?;

        let auth_resp = transport.recv_frame().await?;
        let auth_pt = noise
            .decrypt_frame(&auth_resp.header, &auth_resp.payload)
            .map_err(|e| NetError::Wire(e.to_wire_code()))?;
        if auth_resp.header.opcode == Opcode::Error {
            return Err(parse_error_frame(&auth_pt));
        }
        if auth_resp.header.opcode != Opcode::Auth {
            return Err(NetError::Wire(ErrorCode::AuthDenied));
        }

        Ok(Self {
            transport,
            noise,
            next_stream_id: 1,
        })
    }

    pub fn transport_name(&self) -> &'static str {
        self.transport.transport_name()
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.noise.handshake_hash()
    }

    fn alloc_stream_id(&mut self) -> u32 {
        let sid = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);
        sid
    }

    async fn send_e2ee(
        &mut self,
        opcode: Opcode,
        frame_flags: u8,
        lane: Lane,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let seq = self.transport.next_seq();
        let epoch = self.transport.epoch();
        let (hdr, ct) = self
            .noise
            .seal_frame(opcode, frame_flags, lane, stream_id, seq, epoch, payload)
            .map_err(|e| NetError::Wire(e.to_wire_code()))?;
        self.transport.send_raw_frame(&hdr, &ct).await
    }

    async fn recv_e2ee(&mut self) -> Result<(ZepFrame, Vec<u8>), NetError> {
        let frame = self.transport.recv_frame().await?;
        let mut pt = self
            .noise
            .decrypt_frame(&frame.header, &frame.payload)
            .map_err(|e| NetError::Wire(e.to_wire_code()))?;
        if (frame.header.flags & flags::COMPRESSED_ZSTD) != 0 {
            pt = zep_wire::zstd_decompress(&pt).map_err(NetError::Wire)?;
        }
        Ok((frame, pt))
    }

    pub async fn heartbeat(&mut self, data: &[u8]) -> Result<Vec<u8>, NetError> {
        self.send_e2ee(Opcode::Heartbeat, flags::END_STREAM, Lane::Control, 0, data)
            .await?;
        let (frame, pt) = self.recv_e2ee().await?;
        if frame.header.opcode == Opcode::Error {
            return Err(parse_error_frame(&pt));
        }
        if frame.header.opcode != Opcode::Heartbeat {
            return Err(NetError::Wire(ErrorCode::InvalidState));
        }
        Ok(pt)
    }

    pub async fn cap_index(&mut self) -> Result<CapIndexPayload, NetError> {
        self.cap_index_raw(&[]).await
    }

    /// Fetches one page of the server-side filtered capability index (offset-based cursor).
    pub async fn cap_index_page(
        &mut self,
        offset: u32,
        limit: u32,
        filter: &str,
    ) -> Result<CapIndexPayload, NetError> {
        let query = zep_wire::CapIndexQuery {
            offset,
            limit,
            filter: filter.to_owned(),
        }
        .try_encode_canon()
        .map_err(NetError::Wire)?;
        self.cap_index_raw(&query).await
    }

    async fn cap_index_raw(&mut self, query: &[u8]) -> Result<CapIndexPayload, NetError> {
        let sid = self.alloc_stream_id();
        self.send_e2ee(
            Opcode::CapIndex,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Interactive,
            sid,
            query,
        )
        .await?;
        let (frame, pt) = self.recv_e2ee().await?;
        if frame.header.opcode == Opcode::Error {
            return Err(parse_error_frame(&pt));
        }
        if frame.header.opcode != Opcode::CapIndex {
            return Err(NetError::Wire(ErrorCode::InvalidState));
        }
        CapIndexPayload::decode_canon(&pt).map_err(NetError::Wire)
    }

    pub async fn cap_schema(&mut self, cap_id: u32) -> Result<CapSchemaResponse, NetError> {
        let sid = self.alloc_stream_id();
        self.send_e2ee(
            Opcode::CapSchema,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Interactive,
            sid,
            &cap_id.to_le_bytes(),
        )
        .await?;
        let (frame, pt) = self.recv_e2ee().await?;
        if frame.header.opcode == Opcode::Error {
            return Err(parse_error_frame(&pt));
        }
        if frame.header.opcode != Opcode::CapSchema {
            return Err(NetError::Wire(ErrorCode::InvalidState));
        }
        CapSchemaResponse::decode_canon(&pt).map_err(NetError::Wire)
    }

    pub async fn exec(
        &mut self,
        cap_id: u32,
        schema_blake3: [u8; 32],
        arg: Vec<u8>,
        idempotency_key: u128,
    ) -> Result<ResultPayload, NetError> {
        self.exec_with_approval(cap_id, schema_blake3, arg, idempotency_key, |_, _| None)
            .await
    }

    /// Executes a single capability with optional interactive Ed25519 approval callback.
    /// If the daemon pauses with `Opcode::ApprovalReq`, invokes `on_approval(req, &handshake_hash)`.
    pub async fn exec_with_approval<F>(
        &mut self,
        cap_id: u32,
        schema_blake3: [u8; 32],
        arg: Vec<u8>,
        idempotency_key: u128,
        mut on_approval: F,
    ) -> Result<ResultPayload, NetError>
    where
        F: FnMut(&ApprovalReqPayload, &[u8; 32]) -> Option<ApprovalRespPayload>,
    {
        let sid = self.alloc_stream_id();
        let body = ExecRequest {
            cap_id,
            schema_blake3,
            idempotency_key,
            arg,
        }
        .encode_canon();
        self.send_e2ee(
            Opcode::Exec,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::ToolCall,
            sid,
            &body,
        )
        .await?;
        self.await_result_handling_approvals(sid, &mut on_approval)
            .await
    }

    pub async fn exec_dag(
        &mut self,
        steps: Vec<DagStep>,
        idempotency_key: u128,
    ) -> Result<ResultPayload, NetError> {
        self.exec_dag_with_approval(steps, idempotency_key, |_, _| None)
            .await
    }

    pub async fn exec_dag_with_approval<F>(
        &mut self,
        steps: Vec<DagStep>,
        idempotency_key: u128,
        mut on_approval: F,
    ) -> Result<ResultPayload, NetError>
    where
        F: FnMut(&ApprovalReqPayload, &[u8; 32]) -> Option<ApprovalRespPayload>,
    {
        let sid = self.alloc_stream_id();
        let body = ExecDagRequest {
            idempotency_key,
            steps,
        }
        .encode_canon();
        self.send_e2ee(
            Opcode::ExecDag,
            flags::END_STREAM | flags::CODEC_CANON | flags::BATCH_DAG,
            Lane::ToolCall,
            sid,
            &body,
        )
        .await?;
        self.await_result_handling_approvals(sid, &mut on_approval)
            .await
    }

    async fn await_result_handling_approvals<F>(
        &mut self,
        sid: u32,
        on_approval: &mut F,
    ) -> Result<ResultPayload, NetError>
    where
        F: FnMut(&ApprovalReqPayload, &[u8; 32]) -> Option<ApprovalRespPayload>,
    {
        let hs_hash = self.noise.handshake_hash();
        let mut streamed: Vec<u8> = Vec::new();
        loop {
            let (frame, pt) = self.recv_e2ee().await?;
            match frame.header.opcode {
                Opcode::Result => {
                    return ResultPayload::decode_canon(&pt).map_err(NetError::Wire);
                }
                Opcode::Data => {
                    // Server streamed a large canon-encoded RESULT as DATA chunks; the final
                    // chunk carries END_STREAM. Bound the accumulator to one max frame payload.
                    if streamed.len().saturating_add(pt.len()) > MAX_FRAME_PAYLOAD as usize {
                        return Err(NetError::Wire(ErrorCode::PayloadTooLarge));
                    }
                    streamed.extend_from_slice(&pt);
                    if (frame.header.flags & flags::END_STREAM) != 0 {
                        return ResultPayload::decode_canon(&streamed).map_err(NetError::Wire);
                    }
                }
                Opcode::Error => {
                    return Err(parse_error_frame(&pt));
                }
                Opcode::ApprovalReq => {
                    let areq = ApprovalReqPayload::decode_canon(&pt).map_err(NetError::Wire)?;
                    let Some(resp) = on_approval(&areq, &hs_hash) else {
                        return Err(NetError::Wire(ErrorCode::ApprovalRequired));
                    };
                    self.send_e2ee(
                        Opcode::ApprovalResp,
                        flags::END_STREAM | flags::CODEC_CANON,
                        Lane::Control,
                        sid,
                        &resp.encode_canon(),
                    )
                    .await?;
                }
                Opcode::Progress => continue,
                _ => return Err(NetError::Wire(ErrorCode::InvalidState)),
            }
        }
    }

    pub async fn subscribe(&mut self, sub_id: u32, uri: &str) -> Result<EventPayload, NetError> {
        let sid = self.alloc_stream_id();
        let sub = SubscribePayload {
            sub_id,
            unsubscribe: false,
            uri: uri.to_owned(),
        }
        .try_encode_canon()
        .map_err(NetError::Wire)?;
        self.send_e2ee(
            Opcode::Subscribe,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Interactive,
            sid,
            &sub,
        )
        .await?;
        let (frame, pt) = self.recv_e2ee().await?;
        if frame.header.opcode == Opcode::Error {
            return Err(parse_error_frame(&pt));
        }
        if frame.header.opcode != Opcode::Event {
            return Err(NetError::Wire(ErrorCode::InvalidState));
        }
        EventPayload::decode_canon(&pt).map_err(NetError::Wire)
    }

    pub async fn unsubscribe(&mut self, sub_id: u32, uri: &str) -> Result<(), NetError> {
        let sid = self.alloc_stream_id();
        let sub = SubscribePayload {
            sub_id,
            unsubscribe: true,
            uri: uri.to_owned(),
        }
        .try_encode_canon()
        .map_err(NetError::Wire)?;
        self.send_e2ee(
            Opcode::Subscribe,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Interactive,
            sid,
            &sub,
        )
        .await
    }

    pub async fn window_update(
        &mut self,
        stream_id: u32,
        credit_delta: u32,
    ) -> Result<(), NetError> {
        let wu = WindowUpdatePayload {
            stream_id,
            credit_delta,
        }
        .encode();
        self.send_e2ee(
            Opcode::WindowUpdate,
            flags::END_STREAM,
            Lane::Control,
            0,
            &wu,
        )
        .await
    }

    pub async fn cancel(&mut self, stream_id: u32) -> Result<ResultPayload, NetError> {
        self.send_e2ee(
            Opcode::Cancel,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Control,
            stream_id,
            &[],
        )
        .await?;
        let (frame, pt) = self.recv_e2ee().await?;
        if frame.header.opcode == Opcode::Error {
            return Err(parse_error_frame(&pt));
        }
        if frame.header.opcode != Opcode::Result {
            return Err(NetError::Wire(ErrorCode::InvalidState));
        }
        ResultPayload::decode_canon(&pt).map_err(NetError::Wire)
    }

    pub async fn resume(
        &mut self,
        job_id: u64,
        byte_offset: u64,
    ) -> Result<ResultPayload, NetError> {
        let sid = self.alloc_stream_id();
        let rp = ResumePayload {
            job_id,
            byte_offset,
        }
        .encode();
        self.send_e2ee(
            Opcode::Resume,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Control,
            sid,
            &rp,
        )
        .await?;
        let (frame, pt) = self.recv_e2ee().await?;
        match frame.header.opcode {
            Opcode::Result => ResultPayload::decode_canon(&pt).map_err(NetError::Wire),
            Opcode::Data => Ok(ResultPayload {
                status: 0,
                body: pt,
            }),
            Opcode::Error => Err(parse_error_frame(&pt)),
            _ => Err(NetError::Wire(ErrorCode::InvalidState)),
        }
    }

    pub async fn close(mut self) -> Result<(), NetError> {
        let _ = self
            .send_e2ee(Opcode::Close, flags::END_STREAM, Lane::Control, 0, &[])
            .await;
        let _ = self.transport.shutdown().await;
        Ok(())
    }
}

fn parse_error_frame(payload: &[u8]) -> NetError {
    if let Ok(err) = ErrorPayload::decode(payload) {
        NetError::Wire(err.code)
    } else {
        NetError::Wire(ErrorCode::ExecFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{hex_encode, AuthDiscovery, TransportEndpoint};
    use crate::tls::{build_server_tls_config, generate_self_signed_localhost};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn parses_http_https_ipv6_and_zep_uris() {
        let u = parse_http_url("https://[::1]:8443/api").unwrap();
        assert!(u.is_https);
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path, "/api");

        let u2 = parse_http_url("http://127.0.0.1:8820").unwrap();
        assert!(!u2.is_https);
        assert_eq!(u2.host, "127.0.0.1");
        assert_eq!(u2.port, 8820);

        assert!(parse_http_url("file:///etc/passwd").is_err());
        assert!(parse_http_url("http://evil.com/\r\nX-Injected: 1").is_err());

        assert_eq!(
            parse_zep_uri("zep+quic://[::1]:4433").unwrap(),
            ParsedZepUri::Quic {
                host: "::1".into(),
                port: 4433,
            }
        );
        assert_eq!(
            parse_zep_uri("zep+wss://example.com:8443/custom").unwrap(),
            ParsedZepUri::Wss {
                host: "example.com".into(),
                port: 8443,
                path: "/custom".into(),
            }
        );
        assert_eq!(
            parse_zep_uri("zep+shm:///tmp/zep.sock").unwrap(),
            ParsedZepUri::Shm {
                socket_path: "/tmp/zep.sock".into(),
            }
        );
        assert!(parse_zep_uri("ws://insecure").is_err());
    }

    #[tokio::test]
    async fn https_tls13_well_known_discovery_verifies_ed25519_manifest() {
        let cert = generate_self_signed_localhost().unwrap();
        let tls_cfg = build_server_tls_config(&cert, vec![b"http/1.1".to_vec()]).unwrap();
        let acceptor = TlsAcceptor::from(tls_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let root_auth = AuthorityKeypair::generate();
        let mut manifest = ZepDiscoveryManifest {
            zep_version: "7.0.1".into(),
            wire_version: 1,
            codecs: vec!["zep-canon".into()],
            server_id: "https-test-zepd".into(),
            noise_static_pubkey: hex_encode(&[0x44; 32]),
            root_authority_pubkey: hex_encode(&root_auth.public_bytes()),
            transports: vec![TransportEndpoint {
                uri: "zep+quic://127.0.0.1:4433".into(),
                zero_rtt: false,
            }],
            auth: Some(AuthDiscovery {
                token_exchange_url: format!("https://{addr}{TOKEN_EXCHANGE_PATH}"),
                methods: vec!["owner_grant".into()],
            }),
            capabilities_digest_blake3: hex_encode(&[0x55; 32]),
            signature_hex: None,
        };
        manifest.sign(&root_auth);
        let body = manifest.to_json_pretty().unwrap();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = tls.read(&mut req_buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            let _ = tls.shutdown().await;
        });

        let fetched = fetch_well_known(&format!("https://{addr}"), Some(&cert.cert_der))
            .await
            .unwrap();
        assert_eq!(fetched.server_id, "https-test-zepd");
        fetched.verify_signature().unwrap();
        srv.await.unwrap();
    }
}
