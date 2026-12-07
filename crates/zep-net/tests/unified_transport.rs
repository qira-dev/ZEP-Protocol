#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use zep_core::{CapRegistry, DagRunner, SessionFsm};
use zep_net::{
    generate_self_signed_localhost, QuicClientEndpoint, QuicServer, QuicTransport, ShmTransport,
    WsServer, WsTransport, ZepTransport,
};
use zep_sec::{AuthorityKeypair, CapabilityScope, CapabilityToken, NoiseHandshake, StaticKeypair};
use zep_shm::ShmChannel;
use zep_wire::{
    flags, CapIndexPayload, DagStep, ErrorCode, ErrorPayload, ExecDagRequest, ExecRequest, Lane,
    Opcode, ResultPayload,
};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn build_registry() -> CapRegistry {
    let mut reg = CapRegistry::new();
    reg.register(1, "echo_upper", "str", b"schema:echo_upper:v1".to_vec());
    reg.register(2, "wrap", "str", b"schema:wrap:v1".to_vec());
    reg
}

/// Transport-agnostic ZEP server handler running identical Phase 1-4 protocol over ANY `ZepTransport`.
async fn serve_zep_session<T: ZepTransport>(
    mut transport: T,
    server_noise_kp: StaticKeypair,
    root_ed_pub: [u8; 32],
) {
    let reg = build_registry();
    let mut dag_runner = DagRunner::default();
    let mut fsm = SessionFsm::new(transport.epoch());
    let mut noise: Option<zep_sec::NoiseSession> = None;
    let mut verified_cap = None;

    while let Ok(frame) = transport.recv_frame().await {
        let hdr = frame.header;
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
                message: "invalid fsm state".into(),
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
                let mut hs = NoiseHandshake::new_ik_responder(server_noise_kp.clone(), b"ZEP/1");
                hs.read_message(&payload).unwrap();
                let resp = hs.write_message(b"ZEP/1-IK-OK").unwrap();
                noise = Some(hs.into_transport().unwrap());
                transport
                    .send_frame(
                        Opcode::Hello,
                        flags::END_STREAM | flags::E2EE,
                        Lane::Control,
                        0,
                        &resp,
                    )
                    .await
                    .unwrap();
            }
            Opcode::Auth => {
                let tok = CapabilityToken::decode(&payload).unwrap();
                let vc = tok.verify_chain(&root_ed_pub, now_unix()).unwrap();
                verified_cap = Some(vc);
                let sess = noise.as_mut().unwrap();
                let seq = transport.next_seq();
                let (shdr, ct) = sess
                    .seal_frame(
                        Opcode::Auth,
                        flags::END_STREAM,
                        Lane::Control,
                        0,
                        seq,
                        transport.epoch(),
                        b"OK",
                    )
                    .unwrap();
                transport.send_raw_frame(&shdr, &ct).await.unwrap();
            }
            Opcode::CapIndex => {
                let idx = reg.index_payload().encode();
                let sess = noise.as_mut().unwrap();
                let seq = transport.next_seq();
                let (shdr, ct) = sess
                    .seal_frame(
                        Opcode::CapIndex,
                        flags::END_STREAM,
                        Lane::Interactive,
                        hdr.stream_id,
                        seq,
                        transport.epoch(),
                        &idx,
                    )
                    .unwrap();
                transport.send_raw_frame(&shdr, &ct).await.unwrap();
            }
            Opcode::Exec => {
                let req = ExecRequest::decode(&payload).unwrap();
                let vc = verified_cap.as_ref().unwrap();
                let sess = noise.as_mut().unwrap();
                let seq = transport.next_seq();
                let (opcode, resp_bytes) =
                    if let Err(e) = vc.authorize_exec(req.cap_id, None, None, now_unix()) {
                        (
                            Opcode::Error,
                            ErrorPayload {
                                code: e.to_wire_code(),
                                message: e.to_string(),
                            }
                            .encode(),
                        )
                    } else if let Err(code) = reg.verify_pin(req.cap_id, &req.schema_blake3) {
                        (
                            Opcode::Error,
                            ErrorPayload {
                                code,
                                message: "schema drift".into(),
                            }
                            .encode(),
                        )
                    } else {
                        let body = match req.cap_id {
                            1 => req.arg.to_ascii_uppercase(),
                            2 => [b"[".as_slice(), &req.arg, b"]".as_slice()].concat(),
                            _ => b"unknown".to_vec(),
                        };
                        (Opcode::Result, ResultPayload { status: 0, body }.encode())
                    };
                let (shdr, ct) = sess
                    .seal_frame(
                        opcode,
                        flags::END_STREAM,
                        Lane::ToolCall,
                        hdr.stream_id,
                        seq,
                        transport.epoch(),
                        &resp_bytes,
                    )
                    .unwrap();
                transport.send_raw_frame(&shdr, &ct).await.unwrap();
            }
            Opcode::ExecDag => {
                let dag = ExecDagRequest::decode(&payload).unwrap();
                let res = dag_runner
                    .execute(&dag, &reg, |cap_id, arg| match cap_id {
                        1 => Ok(arg.to_ascii_uppercase()),
                        2 => Ok([b"[".as_slice(), arg, b"]".as_slice()].concat()),
                        _ => Err("unknown cap".into()),
                    })
                    .unwrap();
                let sess = noise.as_mut().unwrap();
                let seq = transport.next_seq();
                let (shdr, ct) = sess
                    .seal_frame(
                        Opcode::Result,
                        flags::END_STREAM | flags::BATCH_DAG,
                        Lane::ToolCall,
                        hdr.stream_id,
                        seq,
                        transport.epoch(),
                        &res.encode(),
                    )
                    .unwrap();
                transport.send_raw_frame(&shdr, &ct).await.unwrap();
            }
            Opcode::Close => {
                let sess = noise.as_mut().unwrap();
                let seq = transport.next_seq();
                let (shdr, ct) = sess
                    .seal_frame(
                        Opcode::Close,
                        flags::END_STREAM,
                        Lane::Control,
                        0,
                        seq,
                        transport.epoch(),
                        b"BYE",
                    )
                    .unwrap();
                let _ = transport.send_raw_frame(&shdr, &ct).await;
                let _ = transport.shutdown().await;
                break;
            }
            _ => {}
        }
    }
}

/// Exact same integration test suite executed identically over `zep+shm://`, `zep+quic://`, and `zep+wss://`.
async fn run_unified_client_suite<T: ZepTransport>(
    mut client: T,
    server_noise_pub: [u8; 32],
    token: &CapabilityToken,
) {
    let client_kp = StaticKeypair::generate();
    let mut hs = NoiseHandshake::new_ik_initiator(client_kp, server_noise_pub, b"ZEP/1");
    let m1 = hs.write_message(b"CLIENT").unwrap();

    // 1. Noise_IK HELLO
    client
        .send_frame(
            Opcode::Hello,
            flags::END_STREAM | flags::E2EE,
            Lane::Control,
            0,
            &m1,
        )
        .await
        .unwrap();
    let f = client.recv_frame().await.unwrap();
    assert_eq!(f.header.opcode, Opcode::Hello);
    assert_eq!(hs.read_message(&f.payload).unwrap(), b"ZEP/1-IK-OK");
    let mut noise = hs.into_transport().unwrap();

    // 2. Encrypted Ed25519 AUTH
    let seq = client.next_seq();
    let (hdr, ct) = noise
        .seal_frame(
            Opcode::Auth,
            flags::END_STREAM,
            Lane::Control,
            0,
            seq,
            client.epoch(),
            &token.encode(),
        )
        .unwrap();
    client.send_raw_frame(&hdr, &ct).await.unwrap();
    let f = client.recv_frame().await.unwrap();
    assert_eq!(f.header.opcode, Opcode::Auth);
    assert_eq!(noise.decrypt_frame(&f.header, &f.payload).unwrap(), b"OK");

    // 3. CAP_INDEX
    let seq = client.next_seq();
    let (hdr, ct) = noise
        .seal_frame(
            Opcode::CapIndex,
            flags::END_STREAM,
            Lane::Interactive,
            1,
            seq,
            client.epoch(),
            &[],
        )
        .unwrap();
    client.send_raw_frame(&hdr, &ct).await.unwrap();
    let f = client.recv_frame().await.unwrap();
    let idx =
        CapIndexPayload::decode(&noise.decrypt_frame(&f.header, &f.payload).unwrap()).unwrap();
    let pins: HashMap<u32, [u8; 32]> = idx
        .entries
        .into_iter()
        .map(|e| (e.cap_id, e.schema_blake3))
        .collect();

    // 4. EXEC over E2EE
    let req = ExecRequest {
        cap_id: 1,
        schema_blake3: pins[&1],
        idempotency_key: 11,
        arg: format!("hello-from-{}", client.transport_name()).into_bytes(),
    };
    let seq = client.next_seq();
    let (hdr, ct) = noise
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            2,
            seq,
            client.epoch(),
            &req.encode(),
        )
        .unwrap();
    client.send_raw_frame(&hdr, &ct).await.unwrap();
    let f = client.recv_frame().await.unwrap();
    let res = ResultPayload::decode(&noise.decrypt_frame(&f.header, &f.payload).unwrap()).unwrap();
    assert_eq!(
        res.body,
        format!(
            "HELLO-FROM-{}",
            client.transport_name().to_ascii_uppercase()
        )
        .into_bytes()
    );

    // 5. EXEC_DAG with $PREV piping in 1 round-trip
    let dag = ExecDagRequest {
        idempotency_key: 22,
        steps: vec![
            DagStep {
                cap_id: 1,
                schema_blake3: pins[&1],
                arg: b"zep".to_vec(),
            },
            DagStep {
                cap_id: 2,
                schema_blake3: pins[&2],
                arg: b"$PREV".to_vec(),
            },
        ],
    };
    let seq = client.next_seq();
    let (hdr, ct) = noise
        .seal_frame(
            Opcode::ExecDag,
            flags::END_STREAM | flags::BATCH_DAG,
            Lane::ToolCall,
            3,
            seq,
            client.epoch(),
            &dag.encode(),
        )
        .unwrap();
    client.send_raw_frame(&hdr, &ct).await.unwrap();
    let f = client.recv_frame().await.unwrap();
    let dag_res =
        ResultPayload::decode(&noise.decrypt_frame(&f.header, &f.payload).unwrap()).unwrap();
    assert!(dag_res.body.windows(5).any(|w| w == b"[ZEP]"));

    // 6. Tampered BLAKE3 schema hash triggers ERR_SCHEMA_DRIFT
    let mut bad_pin = pins[&1];
    bad_pin[0] ^= 0xFF;
    let bad_req = ExecRequest {
        cap_id: 1,
        schema_blake3: bad_pin,
        idempotency_key: 33,
        arg: b"drift".to_vec(),
    };
    let seq = client.next_seq();
    let (hdr, ct) = noise
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            4,
            seq,
            client.epoch(),
            &bad_req.encode(),
        )
        .unwrap();
    client.send_raw_frame(&hdr, &ct).await.unwrap();
    let f = client.recv_frame().await.unwrap();
    assert_eq!(f.header.opcode, Opcode::Error);
    let err = ErrorPayload::decode(&noise.decrypt_frame(&f.header, &f.payload).unwrap()).unwrap();
    assert_eq!(err.code, ErrorCode::SchemaDrift);

    // 7. Graceful CLOSE
    let seq = client.next_seq();
    let (hdr, ct) = noise
        .seal_frame(
            Opcode::Close,
            flags::END_STREAM,
            Lane::Control,
            0,
            seq,
            client.epoch(),
            &[],
        )
        .unwrap();
    client.send_raw_frame(&hdr, &ct).await.unwrap();
    let f = client.recv_frame().await.unwrap();
    assert_eq!(f.header.opcode, Opcode::Close);
}

fn mint_test_token(root: &AuthorityKeypair) -> CapabilityToken {
    let holder = AuthorityKeypair::generate();
    CapabilityToken::mint(
        root,
        holder.public_bytes(),
        CapabilityScope {
            cap_ids: vec![1, 2],
            path_prefixes: vec![],
            max_timeout_ms: 5_000,
            max_rate_per_sec: 1_000,
            expires_at_unix: now_unix() + 600,
            delegatable: false,
        },
    )
}

#[tokio::test]
async fn unified_suite_passes_identically_over_shm_quic_and_wss() {
    let server_kp = StaticKeypair::generate();
    let root_auth = AuthorityKeypair::generate();
    let token = mint_test_token(&root_auth);
    let cert = generate_self_signed_localhost().unwrap();

    // 1. zep+shm:// (Linux memfd ring / macOS & Windows local IPC)
    {
        let (srv_ch, cli_ch) = ShmChannel::pair(64 * 1024, 1).unwrap();

        let srv = tokio::spawn(serve_zep_session(
            ShmTransport::new(srv_ch),
            server_kp.clone(),
            root_auth.public_bytes(),
        ));
        run_unified_client_suite(ShmTransport::new(cli_ch), server_kp.public_bytes(), &token).await;
        srv.await.unwrap();
    }

    // 2. zep+quic:// (QUIC over UDP + TLS 1.3)
    {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let quic_srv = std::sync::Arc::new(QuicServer::bind(addr, &cert).unwrap());
        let bound = quic_srv.local_addr().unwrap();
        let srv_ref = std::sync::Arc::clone(&quic_srv);
        let skp = server_kp.clone();
        let rpub = root_auth.public_bytes();

        let srv = tokio::spawn(async move {
            let conn = srv_ref.accept().await.unwrap();
            serve_zep_session(conn, skp, rpub).await;
        });

        let cli = QuicTransport::connect(bound, "localhost", &cert.cert_der)
            .await
            .unwrap();
        run_unified_client_suite(cli, server_kp.public_bytes(), &token).await;
        srv.await.unwrap();
    }

    // 3. zep+wss:// (Binary WebSocket over TLS 1.3)
    {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ws_srv = WsServer::bind(addr, &cert).await.unwrap();
        let bound = ws_srv.local_addr().unwrap();
        let skp = server_kp.clone();
        let rpub = root_auth.public_bytes();

        let srv = tokio::spawn(async move {
            let conn = ws_srv.accept().await.unwrap();
            serve_zep_session(conn, skp, rpub).await;
        });

        let cli = WsTransport::connect(bound, "localhost", &cert.cert_der)
            .await
            .unwrap();
        run_unified_client_suite(cli, server_kp.public_bytes(), &token).await;
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn quic_0rtt_reconnect_executes_full_zep_suite() {
    let server_kp = StaticKeypair::generate();
    let root_auth = AuthorityKeypair::generate();
    let token = mint_test_token(&root_auth);
    let cert = generate_self_signed_localhost().unwrap();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let quic_srv = std::sync::Arc::new(QuicServer::bind_0rtt(addr, &cert).unwrap());
    let bound = quic_srv.local_addr().unwrap();

    // Accept two sequential connections: first warms TLS 1.3 session ticket, second uses 0-RTT.
    let srv_ref = std::sync::Arc::clone(&quic_srv);
    let skp = server_kp.clone();
    let rpub = root_auth.public_bytes();
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let conn = srv_ref.accept().await.unwrap();
            serve_zep_session(conn, skp.clone(), rpub).await;
        }
    });

    let client_ep = QuicClientEndpoint::new(&cert.cert_der).unwrap();

    // Connection 1 (1-RTT): warms session ticket cache
    let cli1 = client_ep.connect(bound, "localhost").await.unwrap();
    run_unified_client_suite(cli1, server_kp.public_bytes(), &token).await;

    // Brief yield so the async TLS 1.3 NewSessionTicket packet is stored by rustls
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    // Connection 2 (0-RTT reconnect): opens stream immediately with early data enabled
    let (cli2, used_0rtt) = client_ep.connect_0rtt(bound, "localhost").await.unwrap();
    assert!(
        used_0rtt,
        "expected QUIC 0-RTT reconnect after warming session ticket"
    );
    run_unified_client_suite(cli2, server_kp.public_bytes(), &token).await;

    srv.await.unwrap();
}
