#![forbid(unsafe_code)]

//! Production Multi-Transport ZEP Daemon (`zepd`).
//!
//! Serves native ZEP v4.0 simultaneously across:
//! - `zep+quic://` (TLS 1.3 + 0-RTT reconnect)
//! - `zep+wss://` (TLS 1.3 Binary WebSocket — Cloudflare Tunnel / HTTP reverse-proxy ready)
//! - HTTP Discovery (`GET /.well-known/zep.json`) & Zero-Trust Token Exchange (`POST /zep/token`)
//! - Local zero-config service registry (`$XDG_RUNTIME_DIR/zep/services.d/<name>.json`)
//!
//! Enforces `Noise_IK` E2EE, `Ed25519` attenuated capability tokens (`zep-cap`), constant-time
//! `BLAKE3` schema pinning, `EXEC_DAG` batching, real-time `SUBSCRIBE`/`EVENT` notifications,
//! and cryptographic `APPROVAL_REQ` / `APPROVAL_RESP` human-in-the-loop verification.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zep_bridge::PcNativeWorker;
use zep_core::{DagRunner, SessionFsm, SubscriptionBroker};
use zep_net::{
    decode_hex32, default_services_dir, generate_self_signed_localhost, hex_encode,
    write_local_descriptor, AuthDiscovery, LocalServiceDescriptor, NetError, QuicServer,
    SelfSignedCert, TokenExchangeRequest, TokenExchangeResponse, TransportEndpoint, WsServer,
    ZepDiscoveryManifest, ZepTransport, TOKEN_EXCHANGE_PATH, WELL_KNOWN_PATH,
};
use zep_sec::{
    verify_approval, AuthorityKeypair, CapabilityScope, CapabilityToken, NoiseHandshake,
    StaticKeypair,
};
use zep_wire::{
    flags, schema_hash, ApprovalReqPayload, ApprovalRespPayload, CapIndexPayload, DagStep,
    ErrorCode, ErrorPayload, ExecDagRequest, ExecRequest, Lane, MediaType, Opcode, ResultPayload,
    SubscribePayload,
};

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub server_id: String,
    pub root_dir: PathBuf,
    pub quic_addr: SocketAddr,
    pub wss_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub services_dir: Option<PathBuf>,
    pub owner_grant_secret: String,
    /// Optional trusted owner Ed25519 pubkey for `APPROVAL_RESP` verification.
    pub owner_approval_pubkey: Option<[u8; 32]>,
    /// Optional cap IDs requiring cryptographic `APPROVAL_REQ`/`APPROVAL_RESP` before execution.
    pub approval_required_caps: Vec<u32>,
}

impl DaemonConfig {
    pub fn local_ephemeral(root_dir: PathBuf, owner_grant_secret: impl Into<String>) -> Self {
        let zero: SocketAddr = "127.0.0.1:0".parse().unwrap();
        Self {
            server_id: format!("zepd-{}", std::process::id()),
            root_dir,
            quic_addr: zero,
            wss_addr: zero,
            http_addr: zero,
            services_dir: Some(default_services_dir()),
            owner_grant_secret: owner_grant_secret.into(),
            owner_approval_pubkey: None,
            approval_required_caps: Vec::new(),
        }
    }
}

struct DaemonState {
    worker: PcNativeWorker,
    noise_kp: StaticKeypair,
    root_auth: AuthorityKeypair,
    owner_grant_hash: [u8; 32],
    owner_approval_pubkey: [u8; 32],
    approval_required_caps: Vec<u32>,
    manifest: ZepDiscoveryManifest,
}

pub struct RunningDaemon {
    pub quic_addr: SocketAddr,
    pub wss_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub cert: SelfSignedCert,
    pub noise_pubkey: [u8; 32],
    pub root_authority_pubkey: [u8; 32],
    pub manifest: ZepDiscoveryManifest,
    descriptor_path: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningDaemon {
    pub async fn start(cfg: DaemonConfig) -> Result<Self, NetError> {
        let cert = generate_self_signed_localhost()?;
        let quic_srv = Arc::new(QuicServer::bind(cfg.quic_addr, &cert)?);
        let quic_addr = quic_srv.local_addr()?;

        let ws_srv = Arc::new(WsServer::bind(cfg.wss_addr, &cert).await?);
        let wss_addr = ws_srv.local_addr()?;

        let http_listener = TcpListener::bind(cfg.http_addr).await?;
        let http_addr = http_listener.local_addr()?;

        let worker = PcNativeWorker::new(&cfg.root_dir);
        let noise_kp = StaticKeypair::generate();
        let root_auth = AuthorityKeypair::generate();
        let owner_approval_pubkey = cfg
            .owner_approval_pubkey
            .unwrap_or_else(|| root_auth.public_bytes());

        let idx_canon = worker.registry().index_payload().encode_canon();
        let cap_digest = hex_encode(&schema_hash(&idx_canon));
        let noise_pub_hex = hex_encode(&noise_kp.public_bytes());
        let root_pub_hex = hex_encode(&root_auth.public_bytes());

        let transports = vec![
            TransportEndpoint {
                uri: format!("zep+quic://{quic_addr}"),
                zero_rtt: true,
            },
            TransportEndpoint {
                uri: format!("zep+wss://{wss_addr}/zep"),
                zero_rtt: false,
            },
        ];

        let manifest = ZepDiscoveryManifest {
            zep_version: env!("CARGO_PKG_VERSION").to_owned(),
            wire_version: zep_wire::ZEP_VERSION,
            codecs: vec!["zep-canon".into(), "rkyv".into()],
            server_id: cfg.server_id.clone(),
            noise_static_pubkey: noise_pub_hex.clone(),
            root_authority_pubkey: root_pub_hex.clone(),
            transports: transports.clone(),
            auth: Some(AuthDiscovery {
                token_exchange_url: format!("http://{http_addr}{TOKEN_EXCHANGE_PATH}"),
                methods: vec!["owner_grant".into()],
            }),
            capabilities_digest_blake3: cap_digest.clone(),
        };

        let descriptor_path = if let Some(ref dir) = cfg.services_dir {
            let desc = LocalServiceDescriptor {
                name: cfg.server_id.clone(),
                pid: std::process::id(),
                zep_version: env!("CARGO_PKG_VERSION").to_owned(),
                transports,
                http_discovery_url: Some(format!("http://{http_addr}{WELL_KNOWN_PATH}")),
                noise_static_pubkey: noise_pub_hex,
                root_authority_pubkey: root_pub_hex,
                capabilities_digest_blake3: cap_digest,
            };
            Some(write_local_descriptor(dir, &desc)?)
        } else {
            None
        };

        let owner_grant_hash = *blake3::hash(cfg.owner_grant_secret.as_bytes()).as_bytes();
        let state = Arc::new(DaemonState {
            worker,
            noise_kp: noise_kp.clone(),
            root_auth: root_auth.clone(),
            owner_grant_hash,
            owner_approval_pubkey,
            approval_required_caps: cfg.approval_required_caps,
            manifest: manifest.clone(),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        // 1. HTTP discovery (`/.well-known/zep.json`) + token exchange (`/zep/token`)
        {
            let st = Arc::clone(&state);
            let mut rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = http_listener.accept() => {
                            if let Ok((stream, _)) = res {
                                let st2 = Arc::clone(&st);
                                tokio::spawn(async move {
                                    let _ = handle_http_conn(stream, st2).await;
                                });
                            }
                        }
                    }
                }
            }));
        }

        // 2. QUIC (TLS 1.3 + 0-RTT)
        {
            let st = Arc::clone(&state);
            let mut rx = shutdown_rx.clone();
            let q = Arc::clone(&quic_srv);
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = q.accept() => {
                            if let Ok(conn) = res {
                                let st2 = Arc::clone(&st);
                                tokio::spawn(async move {
                                    serve_zep_transport(conn, st2).await;
                                });
                            }
                        }
                    }
                }
            }));
        }

        // 3. Binary WebSocket over TLS 1.3 (`zep+wss://`)
        {
            let st = Arc::clone(&state);
            let mut rx = shutdown_rx;
            let w = Arc::clone(&ws_srv);
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = w.accept() => {
                            if let Ok(conn) = res {
                                let st2 = Arc::clone(&st);
                                tokio::spawn(async move {
                                    serve_zep_transport(conn, st2).await;
                                });
                            }
                        }
                    }
                }
            }));
        }

        Ok(Self {
            quic_addr,
            wss_addr,
            http_addr,
            cert,
            noise_pubkey: noise_kp.public_bytes(),
            root_authority_pubkey: root_auth.public_bytes(),
            manifest,
            descriptor_path,
            shutdown_tx,
            tasks,
        })
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for t in self.tasks.drain(..) {
            t.abort();
        }
        if let Some(p) = self.descriptor_path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for t in &self.tasks {
            t.abort();
        }
        if let Some(p) = self.descriptor_path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

async fn handle_http_conn(stream: TcpStream, state: Arc<DaemonState>) -> Result<(), NetError> {
    let mut rdr = BufReader::new(stream);
    let mut req_line = String::new();
    if rdr.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = rdr.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0).min(64 * 1024);
            }
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        rdr.read_exact(&mut body).await?;
    }

    let parts: Vec<&str> = req_line.split_whitespace().collect();
    let (method, path) = (
        parts.first().copied().unwrap_or(""),
        parts.get(1).copied().unwrap_or(""),
    );

    let (status, resp_body) = match (method, path) {
        ("GET", WELL_KNOWN_PATH) => match state.manifest.to_json_pretty() {
            Ok(j) => ("200 OK", j),
            Err(e) => ("500 Internal Server Error", format!(r#"{{"error":"{e}"}}"#)),
        },
        ("GET", "/health") => (
            "200 OK",
            serde_json::json!({
                "ok": true,
                "protocol": "zep",
                "version": env!("CARGO_PKG_VERSION"),
                "server_id": state.manifest.server_id,
                "caps": state.worker.registry().index_payload().entries.len()
            })
            .to_string(),
        ),
        ("POST", TOKEN_EXCHANGE_PATH) => {
            match serde_json::from_slice::<TokenExchangeRequest>(&body) {
                Ok(req) => {
                    let got_hash = *blake3::hash(req.credential.as_bytes()).as_bytes();
                    if req.grant_type != "owner_grant"
                        || !ct_eq_32(&got_hash, &state.owner_grant_hash)
                    {
                        ("403 Forbidden", r#"{"error":"invalid_grant"}"#.to_owned())
                    } else if let Ok(subject_pub) = decode_hex32(&req.subject_pubkey_hex) {
                        let ttl = req.ttl_secs.unwrap_or(3600).clamp(10, 86_400);
                        let expires = now_unix() + ttl;
                        let all_caps: Vec<u32> = state
                            .worker
                            .registry()
                            .index_payload()
                            .entries
                            .into_iter()
                            .map(|e| e.cap_id)
                            .collect();
                        let caps = if req.requested_caps.is_empty() {
                            all_caps
                        } else {
                            req.requested_caps
                                .into_iter()
                                .filter(|c| all_caps.contains(c))
                                .collect()
                        };
                        let tok = CapabilityToken::mint(
                            &state.root_auth,
                            subject_pub,
                            CapabilityScope {
                                cap_ids: caps,
                                path_prefixes: req.requested_prefixes,
                                max_timeout_ms: 120_000,
                                max_rate_per_sec: 10_000,
                                expires_at_unix: expires,
                                delegatable: true,
                            },
                        );
                        let resp = TokenExchangeResponse {
                            token_hex: hex_encode(&tok.encode()),
                            expires_at_unix: expires,
                            root_authority_pubkey: hex_encode(&state.root_auth.public_bytes()),
                            noise_static_pubkey: hex_encode(&state.noise_kp.public_bytes()),
                        };
                        (
                            "200 OK",
                            serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into()),
                        )
                    } else {
                        (
                            "400 Bad Request",
                            r#"{"error":"invalid_subject_pubkey_hex"}"#.to_owned(),
                        )
                    }
                }
                Err(_) => (
                    "400 Bad Request",
                    r#"{"error":"malformed_json"}"#.to_owned(),
                ),
            }
        }
        _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
    };

    let http_resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let mut w = rdr.into_inner();
    w.write_all(http_resp.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn send_e2ee<T: ZepTransport>(
    transport: &mut T,
    sess: &mut zep_sec::NoiseSession,
    opcode: Opcode,
    frame_flags: u8,
    lane: Lane,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), NetError> {
    let seq = transport.next_seq();
    let (hdr, ct) = sess
        .seal_frame(
            opcode,
            frame_flags,
            lane,
            stream_id,
            seq,
            transport.epoch(),
            payload,
        )
        .map_err(|e| NetError::Wire(e.to_wire_code()))?;
    transport.send_raw_frame(&hdr, &ct).await
}

async fn serve_zep_transport<T: ZepTransport>(mut transport: T, state: Arc<DaemonState>) {
    let mut fsm = SessionFsm::new(transport.epoch());
    let mut dag_runner = DagRunner::default();
    let mut pubsub = SubscriptionBroker::new();
    let mut noise: Option<zep_sec::NoiseSession> = None;
    let mut verified_cap = None;
    let mut pending_approval: Option<(ApprovalReqPayload, ExecRequest, bool, u32)> = None;
    let mut approval_seq: u64 = 1;

    while let Ok(frame) = transport.recv_frame().await {
        let hdr = frame.header;
        let use_canon = (hdr.flags & flags::CODEC_CANON) != 0;
        let codec_flag = if use_canon {
            flags::CODEC_CANON
        } else {
            flags::NONE
        };

        let payload = if hdr.opcode != Opcode::Hello {
            if let Some(sess) = noise.as_mut() {
                match sess.decrypt_frame(&hdr, &frame.payload) {
                    Ok(pt) => pt,
                    Err(e) => {
                        let err = ErrorPayload {
                            code: e.to_wire_code(),
                            message: e.to_string(),
                        }
                        .encode();
                        let _ = transport
                            .send_frame(
                                Opcode::Error,
                                flags::END_STREAM,
                                Lane::Control,
                                hdr.stream_id,
                                &err,
                            )
                            .await;
                        break;
                    }
                }
            } else {
                frame.payload
            }
        } else {
            frame.payload
        };

        if let Err(code) = fsm.on_frame(hdr.opcode, hdr.seq) {
            let err = ErrorPayload {
                code,
                message: "invalid fsm transition".into(),
            }
            .encode();
            let _ = transport
                .send_frame(
                    Opcode::Error,
                    flags::END_STREAM,
                    Lane::Control,
                    hdr.stream_id,
                    &err,
                )
                .await;
            break;
        }

        match hdr.opcode {
            Opcode::Hello => {
                let mut hs = NoiseHandshake::new_ik_responder(state.noise_kp.clone(), b"ZEP/1");
                if hs.read_message(&payload).is_err() {
                    break;
                }
                let Ok(resp) = hs.write_message(b"ZEP/4-IK-OK") else {
                    break;
                };
                let Ok(sess) = hs.into_transport() else {
                    break;
                };
                noise = Some(sess);
                if transport
                    .send_frame(
                        Opcode::Hello,
                        flags::END_STREAM | flags::E2EE,
                        Lane::Control,
                        0,
                        &resp,
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Opcode::Auth => {
                let Some(sess) = noise.as_mut() else { break };
                match CapabilityToken::decode(&payload)
                    .and_then(|t| t.verify_chain(&state.root_auth.public_bytes(), now_unix()))
                {
                    Ok(vc) => {
                        verified_cap = Some(vc);
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::Auth,
                            flags::END_STREAM,
                            Lane::Control,
                            0,
                            b"OK",
                        )
                        .await;
                    }
                    Err(e) => {
                        let err = ErrorPayload {
                            code: e.to_wire_code(),
                            message: e.to_string(),
                        }
                        .encode();
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::Error,
                            flags::END_STREAM,
                            Lane::Control,
                            0,
                            &err,
                        )
                        .await;
                        break;
                    }
                }
            }
            Opcode::CapIndex => {
                let Some(sess) = noise.as_mut() else { break };
                let idx: CapIndexPayload = state.worker.registry().index_payload();
                let bytes = if use_canon {
                    idx.encode_canon()
                } else {
                    idx.encode()
                };
                let _ = send_e2ee(
                    &mut transport,
                    sess,
                    Opcode::CapIndex,
                    flags::END_STREAM | codec_flag,
                    Lane::Interactive,
                    hdr.stream_id,
                    &bytes,
                )
                .await;
            }
            Opcode::CapSchema => {
                let Some(sess) = noise.as_mut() else { break };
                if payload.len() == 4 {
                    let cap_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    match state.worker.registry().schema_response(cap_id) {
                        Ok(resp) => {
                            let bytes = if use_canon {
                                resp.encode_canon()
                            } else {
                                resp.encode()
                            };
                            let _ = send_e2ee(
                                &mut transport,
                                sess,
                                Opcode::CapSchema,
                                flags::END_STREAM | codec_flag,
                                Lane::Interactive,
                                hdr.stream_id,
                                &bytes,
                            )
                            .await;
                        }
                        Err(code) => {
                            let err = ErrorPayload {
                                code,
                                message: "cap not found".into(),
                            }
                            .encode();
                            let _ = send_e2ee(
                                &mut transport,
                                sess,
                                Opcode::Error,
                                flags::END_STREAM,
                                Lane::Control,
                                hdr.stream_id,
                                &err,
                            )
                            .await;
                        }
                    }
                }
            }
            Opcode::Subscribe => {
                let Some(sess) = noise.as_mut() else { break };
                match SubscribePayload::decode_canon(&payload) {
                    Ok(sub) => {
                        if let Err(code) = pubsub.apply(&sub) {
                            let err = ErrorPayload {
                                code,
                                message: "subscribe failed".into(),
                            }
                            .encode();
                            let _ = send_e2ee(
                                &mut transport,
                                sess,
                                Opcode::Error,
                                flags::END_STREAM,
                                Lane::Control,
                                hdr.stream_id,
                                &err,
                            )
                            .await;
                        } else {
                            // Confirm subscription by pushing initial subscribed revision event
                            if !sub.unsubscribe {
                                let events = pubsub.publish(
                                    &sub.uri,
                                    MediaType::Json,
                                    br#"{"subscribed":true}"#.to_vec(),
                                );
                                for ev in events {
                                    let _ = send_e2ee(
                                        &mut transport,
                                        sess,
                                        Opcode::Event,
                                        flags::END_STREAM | flags::CODEC_CANON,
                                        Lane::Interactive,
                                        hdr.stream_id,
                                        &ev.encode_canon(),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    Err(code) => {
                        let err = ErrorPayload {
                            code,
                            message: "bad subscribe payload".into(),
                        }
                        .encode();
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::Error,
                            flags::END_STREAM,
                            Lane::Control,
                            hdr.stream_id,
                            &err,
                        )
                        .await;
                    }
                }
            }
            Opcode::Exec => {
                let (Some(sess), Some(vc)) = (noise.as_mut(), verified_cap.as_ref()) else {
                    break;
                };
                let req = if use_canon {
                    ExecRequest::decode_canon(&payload)
                } else {
                    ExecRequest::decode(&payload)
                };
                let Ok(req) = req else {
                    let err = ErrorPayload {
                        code: ErrorCode::DecodeError,
                        message: "bad exec payload".into(),
                    }
                    .encode();
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::Error,
                        flags::END_STREAM,
                        Lane::Control,
                        hdr.stream_id,
                        &err,
                    )
                    .await;
                    continue;
                };

                if let Err(e) = vc.authorize_exec(req.cap_id, None, None, now_unix()) {
                    let err = ErrorPayload {
                        code: e.to_wire_code(),
                        message: e.to_string(),
                    }
                    .encode();
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::Error,
                        flags::END_STREAM,
                        Lane::Control,
                        hdr.stream_id,
                        &err,
                    )
                    .await;
                    continue;
                }
                if let Err(code) = state
                    .worker
                    .registry()
                    .verify_pin(req.cap_id, &req.schema_blake3)
                {
                    let err = ErrorPayload {
                        code,
                        message: "schema hash drift".into(),
                    }
                    .encode();
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::Error,
                        flags::END_STREAM,
                        Lane::Control,
                        hdr.stream_id,
                        &err,
                    )
                    .await;
                    continue;
                }

                // Cryptographic Human-in-the-Loop Approval Gate when configured for this cap
                if state.approval_required_caps.contains(&req.cap_id) {
                    let aid = approval_seq;
                    approval_seq += 1;
                    let areq = ApprovalReqPayload {
                        approval_id: aid,
                        cap_id: req.cap_id,
                        args_blake3: schema_hash(&req.arg),
                        summary: format!("Approve cap_id={} execution", req.cap_id),
                    };
                    let encoded = areq.encode_canon();
                    pending_approval = Some((areq, req, use_canon, hdr.stream_id));
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::ApprovalReq,
                        flags::END_STREAM | flags::CODEC_CANON,
                        Lane::Control,
                        hdr.stream_id,
                        &encoded,
                    )
                    .await;
                    continue;
                }

                let (op, out_bytes, out_flags) = execute_worker_req(&state.worker, &req, use_canon);
                let _ = send_e2ee(
                    &mut transport,
                    sess,
                    op,
                    out_flags,
                    Lane::ToolCall,
                    hdr.stream_id,
                    &out_bytes,
                )
                .await;
            }
            Opcode::ApprovalResp => {
                let Some(sess) = noise.as_mut() else { break };
                let Some((expected_req, exec_req, orig_canon, orig_stream)) =
                    pending_approval.take()
                else {
                    let err = ErrorPayload {
                        code: ErrorCode::InvalidState,
                        message: "no pending approval".into(),
                    }
                    .encode();
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::Error,
                        flags::END_STREAM,
                        Lane::Control,
                        hdr.stream_id,
                        &err,
                    )
                    .await;
                    continue;
                };
                match ApprovalRespPayload::decode_canon(&payload)
                    .map_err(|_| None)
                    .and_then(|resp| {
                        verify_approval(
                            &resp,
                            &expected_req,
                            &state.owner_approval_pubkey,
                            now_unix(),
                        )
                        .map_err(Some)
                    }) {
                    Ok(true) => {
                        let (op, out_bytes, out_flags) =
                            execute_worker_req(&state.worker, &exec_req, orig_canon);
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            op,
                            out_flags,
                            Lane::ToolCall,
                            orig_stream,
                            &out_bytes,
                        )
                        .await;
                    }
                    Ok(false) | Err(_) => {
                        let err = ErrorPayload {
                            code: ErrorCode::ApprovalDenied,
                            message: "approval denied or invalid signature".into(),
                        }
                        .encode();
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::Error,
                            flags::END_STREAM,
                            Lane::Control,
                            orig_stream,
                            &err,
                        )
                        .await;
                    }
                }
            }
            Opcode::ExecDag => {
                let (Some(sess), Some(vc)) = (noise.as_mut(), verified_cap.as_ref()) else {
                    break;
                };
                let dag = if use_canon {
                    ExecDagRequest::decode_canon(&payload)
                } else {
                    ExecDagRequest::decode(&payload)
                };
                let Ok(dag) = dag else { continue };

                let mut denied = None;
                for s in &dag.steps {
                    if let Err(e) = vc.authorize_exec(s.cap_id, None, None, now_unix()) {
                        denied = Some((e.to_wire_code(), e.to_string()));
                        break;
                    }
                }
                if let Some((code, message)) = denied {
                    let err = ErrorPayload { code, message }.encode();
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::Error,
                        flags::END_STREAM,
                        Lane::Control,
                        hdr.stream_id,
                        &err,
                    )
                    .await;
                    continue;
                }
                let worker = &state.worker;
                match dag_runner
                    .execute(&dag, worker.registry(), |cid, arg| worker.execute(cid, arg))
                {
                    Ok(res) => {
                        let bytes = if use_canon {
                            res.encode_canon()
                        } else {
                            res.encode()
                        };
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::Result,
                            flags::END_STREAM | flags::BATCH_DAG | codec_flag,
                            Lane::ToolCall,
                            hdr.stream_id,
                            &bytes,
                        )
                        .await;
                    }
                    Err((code, message)) => {
                        let err = ErrorPayload { code, message }.encode();
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::Error,
                            flags::END_STREAM,
                            Lane::Control,
                            hdr.stream_id,
                            &err,
                        )
                        .await;
                    }
                }
            }
            Opcode::Close => {
                if let Some(sess) = noise.as_mut() {
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::Close,
                        flags::END_STREAM,
                        Lane::Control,
                        0,
                        b"BYE",
                    )
                    .await;
                }
                let _ = transport.shutdown().await;
                break;
            }
            _ => {}
        }
    }
}

fn execute_worker_req(
    worker: &PcNativeWorker,
    req: &ExecRequest,
    use_canon: bool,
) -> (Opcode, Vec<u8>, u8) {
    match worker.execute(req.cap_id, &req.arg) {
        Ok(body) => {
            let res = ResultPayload { status: 0, body };
            let bytes = if use_canon {
                res.encode_canon()
            } else {
                res.encode()
            };
            let fl = flags::END_STREAM
                | if use_canon {
                    flags::CODEC_CANON
                } else {
                    flags::NONE
                };
            (Opcode::Result, bytes, fl)
        }
        Err(msg) => (
            Opcode::Error,
            ErrorPayload {
                code: ErrorCode::ExecFailed,
                message: msg,
            }
            .encode(),
            flags::END_STREAM,
        ),
    }
}

/// Helper to build a single-step `DagStep` cleanly for callers.
pub fn make_dag_step(cap_id: u32, schema_blake3: [u8; 32], arg: Vec<u8>) -> DagStep {
    DagStep {
        cap_id,
        schema_blake3,
        arg,
    }
}
