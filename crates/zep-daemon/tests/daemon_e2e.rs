#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zep_bridge::{CAP_PC_GREP, CAP_PC_LIST, CAP_PC_READ, CAP_PC_SHELL, CAP_PC_WRITE};
use zep_daemon::{DaemonConfig, RunningDaemon};
use zep_net::{
    decode_hex_vec, discover_local_services, hex_encode, QuicClientEndpoint, TokenExchangeRequest,
    TokenExchangeResponse, WsTransport, ZepDiscoveryManifest, ZepTransport, TOKEN_EXCHANGE_PATH,
    WELL_KNOWN_PATH,
};
use zep_sec::{
    encode_auth_with_pop, sign_approval_bound, AuthorityKeypair, CapabilityToken, NoiseHandshake,
    StaticKeypair,
};
use zep_wire::{
    flags, ApprovalReqPayload, CapIndexPayload, DagStep, ErrorCode, ErrorPayload, EventPayload,
    ExecDagRequest, ExecRequest, Lane, Opcode, ResultPayload, ResumePayload, SubscribePayload,
};

struct TmpDir(PathBuf);
impl TmpDir {
    fn new(tag: &str) -> Self {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("zepd_e2e_{tag}_{}_{n}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(fs::canonicalize(&p).unwrap())
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn http_req_raw(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    String::from_utf8(out).unwrap()
}

async fn http_req(addr: std::net::SocketAddr, req: &str) -> String {
    let txt = http_req_raw(addr, req).await;
    txt.split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or(txt)
}

#[tokio::test]
async fn zepd_discovery_token_exchange_quic_0rtt_wss_pubsub_and_approval() {
    let root = TmpDir::new("root");
    let svc_dir = TmpDir::new("services");
    let wal_dir = TmpDir::new("wal");
    fs::write(root.0.join("hello.txt"), "hello-from-zepd-v4").unwrap();

    let owner_approval = AuthorityKeypair::generate();
    let mut cfg = DaemonConfig::local_ephemeral(root.0.clone(), "super-grant-secret");
    cfg.services_dir = Some(svc_dir.0.clone());
    cfg.wal_dir = Some(wal_dir.0.clone());
    cfg.owner_approval_pubkey = Some(owner_approval.public_bytes());
    cfg.approval_required_caps = vec![CAP_PC_WRITE];
    #[cfg(target_os = "linux")]
    let shm_sock = svc_dir.0.join("zepd_test.sock");
    #[cfg(target_os = "linux")]
    {
        cfg.shm_socket_path = Some(shm_sock.clone());
    }

    let daemon = RunningDaemon::start(cfg).await.unwrap();

    // 1. Verify local zero-config auto-discovery
    let locals = discover_local_services(&svc_dir.0).unwrap();
    assert_eq!(locals.len(), 1);
    assert_eq!(
        locals[0].noise_static_pubkey,
        hex_encode(&daemon.noise_pubkey)
    );

    // 2. Fetch `GET /.well-known/zep.json` and verify Ed25519 manifest signature
    let manifest_raw = http_req(
        daemon.http_addr,
        &format!("GET {WELL_KNOWN_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    )
    .await;
    let manifest = ZepDiscoveryManifest::from_json(&manifest_raw).unwrap();
    manifest.verify_signature().unwrap();
    assert_eq!(manifest.noise_pubkey_bytes().unwrap(), daemon.noise_pubkey);

    // 3. Exchange grant at `POST /zep/token` for Ed25519 `zep-cap` token
    let client_auth = AuthorityKeypair::generate();
    let ex_req = serde_json::to_string(&TokenExchangeRequest {
        grant_type: "owner_grant".into(),
        credential: "super-grant-secret".into(),
        subject_pubkey_hex: hex_encode(&client_auth.public_bytes()),
        requested_caps: vec![CAP_PC_LIST, CAP_PC_READ, CAP_PC_WRITE, CAP_PC_GREP],
        requested_prefixes: vec![],
        ttl_secs: Some(600),
    })
    .unwrap();
    let ex_raw = http_req(
        daemon.http_addr,
        &format!(
            "POST {TOKEN_EXCHANGE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ex_req}",
            ex_req.len()
        ),
    )
    .await;
    let ex_resp: TokenExchangeResponse = serde_json::from_str(&ex_raw).unwrap();
    let token_bytes = decode_hex_vec(&ex_resp.token_hex).unwrap();
    let token = CapabilityToken::decode(&token_bytes).unwrap();
    assert!(
        !token.root_scope.delegatable,
        "exchanged tokens default non-delegatable"
    );

    // 4. Connect via QUIC (1-RTT warms ticket, 2nd connect verifies 0-RTT!) with ZEP-Canon codec
    let qep = QuicClientEndpoint::new(&daemon.cert.cert_der).unwrap();
    let c1 = qep.connect(daemon.quic_addr, "localhost").await.unwrap();
    run_client_flow(
        c1,
        daemon.noise_pubkey,
        &daemon.manifest.server_id,
        &root.0,
        &client_auth,
        &token,
        &owner_approval,
    )
    .await;

    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let (c2, used_0rtt) = qep
        .connect_0rtt(daemon.quic_addr, "localhost")
        .await
        .unwrap();
    assert!(used_0rtt, "expected QUIC 0-RTT reconnect against zepd");
    run_client_flow(
        c2,
        daemon.noise_pubkey,
        &daemon.manifest.server_id,
        &root.0,
        &client_auth,
        &token,
        &owner_approval,
    )
    .await;

    // 5. Connect via `zep+wss://` (Cloudflare Tunnel compatible binary WebSocket)
    let ws = WsTransport::connect(daemon.wss_addr, "localhost", &daemon.cert.cert_der)
        .await
        .unwrap();
    run_client_flow(
        ws,
        daemon.noise_pubkey,
        &daemon.manifest.server_id,
        &root.0,
        &client_auth,
        &token,
        &owner_approval,
    )
    .await;

    // 6. Connect via Linux native `zep+shm://` Unix socket!
    #[cfg(target_os = "linux")]
    {
        let sock = shm_sock.clone();
        let ch = tokio::task::spawn_blocking(move || {
            let u = std::os::unix::net::UnixStream::connect(&sock).unwrap();
            zep_shm::ShmChannel::connect_over_unix(&u, 1).unwrap()
        })
        .await
        .unwrap();
        let shm_t = zep_net::ShmTransport::new(ch);
        run_client_flow(
            shm_t,
            daemon.noise_pubkey,
            &daemon.manifest.server_id,
            &root.0,
            &client_auth,
            &token,
            &owner_approval,
        )
        .await;
    }

    daemon.shutdown().await;
    assert!(discover_local_services(&svc_dir.0).unwrap().is_empty());
}

#[tokio::test]
async fn audit_regression_zepd_pop_http_bounds_dag_approval_path_scope_and_strike_register() {
    let root = TmpDir::new("audit_root");
    let sub_a = root.0.join("allowed");
    let sub_b = root.0.join("forbidden");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();
    fs::write(sub_a.join("ok.txt"), "allowed-data").unwrap();
    fs::write(sub_b.join("secret.txt"), "forbidden-data").unwrap();

    let owner_approval = AuthorityKeypair::generate();
    let mut cfg = DaemonConfig::local_ephemeral(root.0.clone(), "audit-secret");
    cfg.services_dir = None;
    cfg.owner_approval_pubkey = Some(owner_approval.public_bytes());
    cfg.approval_required_caps = vec![CAP_PC_WRITE];

    let daemon = RunningDaemon::start(cfg).await.unwrap();

    // 1. HTTP parser hardening: oversized header (>16 KiB) -> 431; duplicate Content-Length -> 400
    let huge_hdr = format!(
        "GET /health HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "A".repeat(20_000)
    );
    let r_431 = http_req_raw(daemon.http_addr, &huge_hdr).await;
    assert!(r_431.starts_with("HTTP/1.1 431"), "got: {r_431}");

    let dup_cl = "POST /zep/token HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
    let r_400 = http_req_raw(daemon.http_addr, dup_cl).await;
    assert!(r_400.starts_with("HTTP/1.1 400"), "got: {r_400}");

    // 2. Empty requested_caps rejected (no wildcard all-caps escalation!)
    let client_auth = AuthorityKeypair::generate();
    let attacker_auth = AuthorityKeypair::generate();
    let empty_caps = serde_json::to_string(&TokenExchangeRequest {
        grant_type: "owner_grant".into(),
        credential: "audit-secret".into(),
        subject_pubkey_hex: hex_encode(&client_auth.public_bytes()),
        requested_caps: vec![],
        requested_prefixes: vec![],
        ttl_secs: Some(300),
    })
    .unwrap();
    let r_empty = http_req_raw(
        daemon.http_addr,
        &format!(
            "POST {TOKEN_EXCHANGE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{empty_caps}",
            empty_caps.len()
        ),
    )
    .await;
    assert!(r_empty.starts_with("HTTP/1.1 400"), "got: {r_empty}");

    // Mint a path-prefix restricted token for `sub_a` only, caps = [READ, WRITE]
    let scoped_req = serde_json::to_string(&TokenExchangeRequest {
        grant_type: "owner_grant".into(),
        credential: "audit-secret".into(),
        subject_pubkey_hex: hex_encode(&client_auth.public_bytes()),
        requested_caps: vec![CAP_PC_READ, CAP_PC_WRITE],
        requested_prefixes: vec![sub_a.to_string_lossy().into_owned()],
        ttl_secs: Some(300),
    })
    .unwrap();
    let scoped_raw = http_req(
        daemon.http_addr,
        &format!(
            "POST {TOKEN_EXCHANGE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{scoped_req}",
            scoped_req.len()
        ),
    )
    .await;
    let ex: TokenExchangeResponse = serde_json::from_str(&scoped_raw).unwrap();
    let token = CapabilityToken::decode(&decode_hex_vec(&ex.token_hex).unwrap()).unwrap();

    // 3. Stolen bearer token (raw token OR PoP signed by wrong key) MUST fail AuthDenied!
    {
        let mut ws = WsTransport::connect(daemon.wss_addr, "localhost", &daemon.cert.cert_der)
            .await
            .unwrap();
        let mut hs = NoiseHandshake::new_ik_initiator(
            StaticKeypair::generate(),
            daemon.noise_pubkey,
            b"ZEP/1",
        );
        let m1 = hs.write_message(b"hi").unwrap();
        ws.send_frame(Opcode::Hello, flags::END_STREAM, Lane::Control, 0, &m1)
            .await
            .unwrap();
        let r = ws.recv_frame().await.unwrap();
        hs.read_message(&r.payload).unwrap();
        let mut sess = hs.into_transport().unwrap();

        let bad_pop = encode_auth_with_pop(
            &token.encode(),
            &attacker_auth,
            &sess.handshake_hash(),
            token.token_id,
        );
        let seq = ws.next_seq();
        let (h, ct) = sess
            .seal_frame(
                Opcode::Auth,
                flags::END_STREAM,
                Lane::Control,
                0,
                seq,
                1,
                &bad_pop,
            )
            .unwrap();
        ws.send_raw_frame(&h, &ct).await.unwrap();
        let r = ws.recv_frame().await.unwrap();
        assert_eq!(r.header.opcode, Opcode::Error);
        let err =
            ErrorPayload::decode(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
        assert_eq!(err.code, ErrorCode::AuthDenied);
    }

    // 4. Noise_IK Hello replay hits strike register (ReplayDetected)!
    {
        let mut hs = NoiseHandshake::new_ik_initiator(
            StaticKeypair::generate(),
            daemon.noise_pubkey,
            b"ZEP/1",
        );
        let m1 = hs.write_message(b"replay-me").unwrap();

        let mut ws1 = WsTransport::connect(daemon.wss_addr, "localhost", &daemon.cert.cert_der)
            .await
            .unwrap();
        ws1.send_frame(Opcode::Hello, flags::END_STREAM, Lane::Control, 0, &m1)
            .await
            .unwrap();
        let r1 = ws1.recv_frame().await.unwrap();
        assert_eq!(r1.header.opcode, Opcode::Hello);

        let mut ws2 = WsTransport::connect(daemon.wss_addr, "localhost", &daemon.cert.cert_der)
            .await
            .unwrap();
        ws2.send_frame(Opcode::Hello, flags::END_STREAM, Lane::Control, 0, &m1)
            .await
            .unwrap();
        let r2 = ws2.recv_frame().await.unwrap();
        assert_eq!(r2.header.opcode, Opcode::Error);
        let err = ErrorPayload::decode(&r2.payload).unwrap();
        assert_eq!(err.code, ErrorCode::ReplayDetected);
    }

    // 5. Authenticated scoped session:
    //    - CAP_INDEX only shows [READ, WRITE] (not SHELL!)
    //    - CAP_SCHEMA for CAP_PC_SHELL returns ScopeDenied
    //    - Reading `forbidden/secret.txt` returns ScopeDenied (path_prefixes enforced!)
    //    - EXEC_DAG containing CAP_PC_WRITE triggers ApprovalReq (no DAG approval bypass!)
    {
        let mut ws = WsTransport::connect(daemon.wss_addr, "localhost", &daemon.cert.cert_der)
            .await
            .unwrap();
        let mut hs = NoiseHandshake::new_ik_initiator(
            StaticKeypair::generate(),
            daemon.noise_pubkey,
            b"ZEP/1",
        );
        let m1 = hs.write_message(b"hi").unwrap();
        ws.send_frame(Opcode::Hello, flags::END_STREAM, Lane::Control, 0, &m1)
            .await
            .unwrap();
        let r = ws.recv_frame().await.unwrap();
        hs.read_message(&r.payload).unwrap();
        let mut sess = hs.into_transport().unwrap();

        let pop = encode_auth_with_pop(
            &token.encode(),
            &client_auth,
            &sess.handshake_hash(),
            token.token_id,
        );
        let seq = ws.next_seq();
        let (h, ct) = sess
            .seal_frame(
                Opcode::Auth,
                flags::END_STREAM,
                Lane::Control,
                0,
                seq,
                1,
                &pop,
            )
            .unwrap();
        ws.send_raw_frame(&h, &ct).await.unwrap();
        let r = ws.recv_frame().await.unwrap();
        assert_eq!(sess.decrypt_frame(&r.header, &r.payload).unwrap(), b"OK");

        // Filtered CAP_INDEX
        let seq = ws.next_seq();
        let (h, ct) = sess
            .seal_frame(
                Opcode::CapIndex,
                flags::END_STREAM | flags::CODEC_CANON,
                Lane::Interactive,
                1,
                seq,
                1,
                &[],
            )
            .unwrap();
        ws.send_raw_frame(&h, &ct).await.unwrap();
        let r = ws.recv_frame().await.unwrap();
        let idx =
            CapIndexPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap())
                .unwrap();
        assert_eq!(idx.entries.len(), 2);
        let read_pin = idx
            .entries
            .iter()
            .find(|e| e.cap_id == CAP_PC_READ)
            .unwrap()
            .schema_blake3;
        let write_pin = idx
            .entries
            .iter()
            .find(|e| e.cap_id == CAP_PC_WRITE)
            .unwrap()
            .schema_blake3;

        // CAP_SCHEMA for unpermitted CAP_PC_SHELL -> ScopeDenied
        let seq = ws.next_seq();
        let (h, ct) = sess
            .seal_frame(
                Opcode::CapSchema,
                flags::END_STREAM | flags::CODEC_CANON,
                Lane::Interactive,
                2,
                seq,
                1,
                &CAP_PC_SHELL.to_le_bytes(),
            )
            .unwrap();
        ws.send_raw_frame(&h, &ct).await.unwrap();
        let r = ws.recv_frame().await.unwrap();
        assert_eq!(r.header.opcode, Opcode::Error);
        let err =
            ErrorPayload::decode(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
        assert_eq!(err.code, ErrorCode::ScopeDenied);

        // Reading outside path_prefixes -> ScopeDenied
        let bad_read = ExecRequest {
            cap_id: CAP_PC_READ,
            schema_blake3: read_pin,
            idempotency_key: 1,
            arg: b"forbidden/secret.txt".to_vec(),
        }
        .encode_canon();
        let seq = ws.next_seq();
        let (h, ct) = sess
            .seal_frame(
                Opcode::Exec,
                flags::END_STREAM | flags::CODEC_CANON,
                Lane::ToolCall,
                3,
                seq,
                1,
                &bad_read,
            )
            .unwrap();
        ws.send_raw_frame(&h, &ct).await.unwrap();
        let r = ws.recv_frame().await.unwrap();
        assert_eq!(r.header.opcode, Opcode::Error);
        let err =
            ErrorPayload::decode(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
        assert_eq!(err.code, ErrorCode::ScopeDenied);

        // EXEC_DAG containing CAP_PC_WRITE MUST trigger ApprovalReq (no bypass!)
        let dag = ExecDagRequest {
            idempotency_key: 500,
            steps: vec![
                DagStep {
                    cap_id: CAP_PC_READ,
                    schema_blake3: read_pin,
                    arg: b"allowed/ok.txt".to_vec(),
                },
                DagStep {
                    cap_id: CAP_PC_WRITE,
                    schema_blake3: write_pin,
                    arg: zep_bridge::PcWriteArgs {
                        path: "allowed/from_dag.txt".into(),
                        content: "approved-dag-write".into(),
                        cwd: String::new(),
                    }
                    .encode(),
                },
            ],
        }
        .encode_canon();
        let seq = ws.next_seq();
        let (h, ct) = sess
            .seal_frame(
                Opcode::ExecDag,
                flags::END_STREAM | flags::BATCH_DAG | flags::CODEC_CANON,
                Lane::ToolCall,
                4,
                seq,
                1,
                &dag,
            )
            .unwrap();
        ws.send_raw_frame(&h, &ct).await.unwrap();
        let r = ws.recv_frame().await.unwrap();
        assert_eq!(
            r.header.opcode,
            Opcode::ApprovalReq,
            "EXEC_DAG must NOT bypass approval!"
        );
        let areq =
            ApprovalReqPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap())
                .unwrap();

        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        let aresp = sign_approval_bound(
            &owner_approval,
            &areq,
            &daemon.manifest.server_id,
            &sess.handshake_hash(),
            true,
            exp,
        )
        .encode_canon();
        let seq = ws.next_seq();
        let (h, ct) = sess
            .seal_frame(
                Opcode::ApprovalResp,
                flags::END_STREAM | flags::CODEC_CANON,
                Lane::Control,
                4,
                seq,
                1,
                &aresp,
            )
            .unwrap();
        ws.send_raw_frame(&h, &ct).await.unwrap();
        let r = ws.recv_frame().await.unwrap();
        assert_eq!(r.header.opcode, Opcode::Result);
        assert_eq!(
            fs::read_to_string(sub_a.join("from_dag.txt")).unwrap(),
            "approved-dag-write"
        );
    }

    daemon.shutdown().await;
}

async fn run_client_flow<T: ZepTransport>(
    mut cli: T,
    server_noise_pub: [u8; 32],
    server_id: &str,
    root_dir: &std::path::Path,
    client_auth: &AuthorityKeypair,
    token: &CapabilityToken,
    owner_approval: &AuthorityKeypair,
) {
    // Noise_IK handshake
    let mut hs =
        NoiseHandshake::new_ik_initiator(StaticKeypair::generate(), server_noise_pub, b"ZEP/1");
    let m1 = hs.write_message(b"hi").unwrap();
    cli.send_frame(Opcode::Hello, flags::END_STREAM, Lane::Control, 0, &m1)
        .await
        .unwrap();
    let r = cli.recv_frame().await.unwrap();
    hs.read_message(&r.payload).unwrap();
    let mut sess = hs.into_transport().unwrap();

    // AUTH with Ed25519 Proof-of-Possession bound to Noise handshake_hash
    let pop_bytes = encode_auth_with_pop(
        &token.encode(),
        client_auth,
        &sess.handshake_hash(),
        token.token_id,
    );
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Auth,
            flags::END_STREAM,
            Lane::Control,
            0,
            seq,
            1,
            &pop_bytes,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    assert_eq!(sess.decrypt_frame(&r.header, &r.payload).unwrap(), b"OK");

    // HEARTBEAT echo
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Heartbeat,
            flags::END_STREAM,
            Lane::Control,
            0,
            seq,
            1,
            b"ping4",
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    assert_eq!(r.header.opcode, Opcode::Heartbeat);
    assert_eq!(sess.decrypt_frame(&r.header, &r.payload).unwrap(), b"ping4");

    // CAP_INDEX via ZEP-Canon
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::CapIndex,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Interactive,
            1,
            seq,
            1,
            &[],
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    let pt = sess.decrypt_frame(&r.header, &r.payload).unwrap();
    let idx = CapIndexPayload::decode_canon(&pt).unwrap();
    let read_pin = idx
        .entries
        .iter()
        .find(|e| e.cap_id == CAP_PC_READ)
        .unwrap()
        .schema_blake3;
    let write_pin = idx
        .entries
        .iter()
        .find(|e| e.cap_id == CAP_PC_WRITE)
        .unwrap()
        .schema_blake3;
    let list_pin = idx
        .entries
        .iter()
        .find(|e| e.cap_id == CAP_PC_LIST)
        .unwrap()
        .schema_blake3;
    let grep_pin = idx
        .entries
        .iter()
        .find(|e| e.cap_id == CAP_PC_GREP)
        .unwrap()
        .schema_blake3;

    // EXEC pc_read over ZEP-Canon (idempotency_key=1 persists to WAL)
    let exec_req = ExecRequest {
        cap_id: CAP_PC_READ,
        schema_blake3: read_pin,
        idempotency_key: 1,
        arg: b"hello.txt".to_vec(),
    }
    .encode_canon();
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::ToolCall,
            2,
            seq,
            1,
            &exec_req,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    let res =
        ResultPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
    assert_eq!(res.body, b"hello-from-zepd-v4");

    // RESUME(job_id=1, byte_offset=6) from WAL
    let resume = ResumePayload {
        job_id: 1,
        byte_offset: 6,
    }
    .encode();
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Resume,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::BulkStream,
            2,
            seq,
            1,
            &resume,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    if r.header.opcode == Opcode::Result {
        let rres = ResultPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap())
            .unwrap();
        assert_eq!(rres.body, b"from-zepd-v4");
    } else {
        // Subsequent sessions using another owner key get ScopeDenied on session 1's WAL job!
        assert_eq!(r.header.opcode, Opcode::Error);
        let err =
            ErrorPayload::decode(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
        assert_eq!(err.code, ErrorCode::ScopeDenied);
    }

    // SUBSCRIBE -> EVENT push verification (authorized path inside token path_prefixes)
    let sub = SubscribePayload {
        sub_id: 5,
        unsubscribe: false,
        uri: format!("file://{}/hello.txt", root_dir.display()),
    }
    .try_encode_canon()
    .unwrap();
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Subscribe,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Interactive,
            3,
            seq,
            1,
            &sub,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    assert_eq!(r.header.opcode, Opcode::Event);
    let ev =
        EventPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
    assert_eq!(ev.sub_id, 5);
    assert_eq!(ev.revision, 1);

    // EXEC_DAG over ZEP-Canon (list + read in 1 RT)
    let dag = ExecDagRequest {
        idempotency_key: 42,
        steps: vec![
            DagStep {
                cap_id: CAP_PC_LIST,
                schema_blake3: list_pin,
                arg: b".".to_vec(),
            },
            DagStep {
                cap_id: CAP_PC_READ,
                schema_blake3: read_pin,
                arg: b"hello.txt".to_vec(),
            },
            // `$STEP[1]` expands to the first step's file content and becomes the grep pattern.
            DagStep {
                cap_id: zep_bridge::CAP_PC_GREP,
                schema_blake3: grep_pin,
                arg: b".|$STEP[1]".to_vec(),
            },
        ],
    }
    .encode_canon();
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::ExecDag,
            flags::END_STREAM | flags::BATCH_DAG | flags::CODEC_CANON,
            Lane::ToolCall,
            4,
            seq,
            1,
            &dag,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    let dag_res =
        ResultPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&dag_res.body).contains("hello-from-zepd-v4"));
    assert!(
        String::from_utf8_lossy(&dag_res.body).contains("hello.txt:1:hello-from-zepd-v4"),
        "$STEP[1] must expand to the read step output and drive the grep"
    );

    // Sensitive CAP_PC_WRITE triggers session-bound APPROVAL_REQ -> owner signs -> executes!
    let write_args = zep_bridge::PcWriteArgs {
        path: "approved.txt".into(),
        content: "signed-by-owner".into(),
        cwd: String::new(),
    }
    .encode();
    let write_exec = ExecRequest {
        cap_id: CAP_PC_WRITE,
        schema_blake3: write_pin,
        idempotency_key: 77,
        arg: write_args,
    }
    .encode_canon();
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::ToolCall,
            5,
            seq,
            1,
            &write_exec,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    assert_eq!(r.header.opcode, Opcode::ApprovalReq);
    let areq =
        ApprovalReqPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap())
            .unwrap();

    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    let aresp = sign_approval_bound(
        owner_approval,
        &areq,
        server_id,
        &sess.handshake_hash(),
        true,
        exp,
    )
    .encode_canon();
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::ApprovalResp,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Control,
            5,
            seq,
            1,
            &aresp,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    assert_eq!(r.header.opcode, Opcode::Result);
    let wres =
        ResultPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&wres.body).starts_with("WROTE "));

    // Also test that denying approval returns ErrorCode::ApprovalDenied
    let bad_write = ExecRequest {
        cap_id: CAP_PC_WRITE,
        schema_blake3: write_pin,
        idempotency_key: 78,
        arg: zep_bridge::PcWriteArgs {
            path: "denied.txt".into(),
            content: "no".into(),
            cwd: String::new(),
        }
        .encode(),
    }
    .encode_canon();
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::ToolCall,
            6,
            seq,
            1,
            &bad_write,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    assert_eq!(r.header.opcode, Opcode::ApprovalReq);
    let areq2 =
        ApprovalReqPayload::decode_canon(&sess.decrypt_frame(&r.header, &r.payload).unwrap())
            .unwrap();
    let deny_resp = sign_approval_bound(
        owner_approval,
        &areq2,
        server_id,
        &sess.handshake_hash(),
        false,
        exp,
    )
    .encode_canon();
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::ApprovalResp,
            flags::END_STREAM | flags::CODEC_CANON,
            Lane::Control,
            6,
            seq,
            1,
            &deny_resp,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    assert_eq!(r.header.opcode, Opcode::Error);
    let err = ErrorPayload::decode(&sess.decrypt_frame(&r.header, &r.payload).unwrap()).unwrap();
    assert_eq!(err.code, ErrorCode::ApprovalDenied);

    // Graceful CLOSE
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Close,
            flags::END_STREAM,
            Lane::Control,
            0,
            seq,
            1,
            &[],
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let _ = cli.recv_frame().await;
    let _ = cli.shutdown().await;
}

#[tokio::test]
async fn zep_client_unified_e2e_over_quic_wss_shm_and_wal_resume() {
    let base = std::env::temp_dir().join(format!(
        "zep_client_e2e_{}_{}",
        std::process::id(),
        zep_sec::random_u64()
    ));
    let root = base.join("ws");
    let wal_dir = base.join("wal");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("note.txt"),
        format!("unified-zep-client-ok\n{}", "x".repeat(4096)),
    )
    .unwrap();
    fs::write(root.join("big.txt"), vec![b'Z'; 600 * 1024]).unwrap();

    let mut cfg = DaemonConfig::local_ephemeral(root.clone(), "client-e2e-grant");
    cfg.services_dir = None;
    cfg.wal_dir = Some(wal_dir);
    cfg.enable_zstd = true;
    #[cfg(target_os = "linux")]
    {
        cfg.shm_socket_path = Some(base.join("zep_client.sock"));
    }

    let daemon = RunningDaemon::start(cfg).await.unwrap();
    let base_url = format!("http://{}", daemon.http_addr);

    // 1. Discover manifest via zep_net::fetch_well_known & verify Ed25519 signature
    let manifest = zep_net::fetch_well_known(&base_url, None).await.unwrap();
    manifest.verify_signature().unwrap();
    let noise_pub = manifest.noise_pubkey_bytes().unwrap();

    // 2. Requesting a prefix outside root must be rejected (403)
    let holder = AuthorityKeypair::generate();
    let bad_req = TokenExchangeRequest {
        grant_type: "owner_grant".into(),
        credential: "client-e2e-grant".into(),
        subject_pubkey_hex: hex_encode(&holder.public_bytes()),
        requested_caps: vec![1, CAP_PC_READ],
        requested_prefixes: vec!["/etc".into()],
        ttl_secs: Some(300),
    };
    assert!(zep_net::exchange_token_http(&base_url, &bad_req, None)
        .await
        .is_err());

    // 3. Exchange valid token via zep_net::exchange_token_http
    let tok_resp = zep_net::exchange_token_http(
        &base_url,
        &TokenExchangeRequest {
            grant_type: "owner_grant".into(),
            credential: "client-e2e-grant".into(),
            subject_pubkey_hex: hex_encode(&holder.public_bytes()),
            requested_caps: vec![1, CAP_PC_READ],
            requested_prefixes: vec![],
            ttl_secs: Some(300),
        },
        None,
    )
    .await
    .unwrap();
    let tok_bytes = decode_hex_vec(&tok_resp.token_hex).unwrap();

    // 4. Drive EVERY advertised transport via ZepClient::connect_uri
    let mut tested_transports = 0usize;
    for ep in &manifest.transports {
        let mut client = zep_net::ZepClient::connect_uri(
            &ep.uri,
            noise_pub,
            &holder,
            &tok_bytes,
            Some(&daemon.cert.cert_der),
        )
        .await
        .unwrap();

        assert_eq!(client.heartbeat(b"hi-client").await.unwrap(), b"hi-client");
        let idx = client.cap_index().await.unwrap();
        let read_entry = idx.entries.iter().find(|e| e.name == "pc_read").unwrap();
        // Server-side CAP_INDEX filter + offset pagination (1-entry page).
        let page = client.cap_index_page(0, 1, "pc_read").await.unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].name, "pc_read");
        assert_eq!(page.entries[0].schema_blake3, read_entry.schema_blake3);
        let page2 = client.cap_index_page(0, 10, "").await.unwrap();
        assert_eq!(page2.entries.len(), idx.entries.len());
        assert!(page2
            .entries
            .iter()
            .any(|e| e.cap_id == page.entries[0].cap_id));
        let schema = client.cap_schema(read_entry.cap_id).await.unwrap();
        assert_eq!(schema.schema_blake3, read_entry.schema_blake3);

        let res = client
            .exec(
                read_entry.cap_id,
                read_entry.schema_blake3,
                b"note.txt".to_vec(),
                (tested_transports as u128) + 9001,
            )
            .await
            .unwrap();
        assert_eq!(res.status, 0);
        assert!(String::from_utf8_lossy(&res.body).contains("unified-zep-client-ok"));

        // Large results are streamed as adaptive DATA chunks; the client reassembles them.
        let big = client
            .exec(
                read_entry.cap_id,
                read_entry.schema_blake3,
                b"big.txt".to_vec(),
                (tested_transports as u128) + 9100,
            )
            .await
            .unwrap();
        assert_eq!(big.status, 0);
        assert_eq!(big.body.len(), 600 * 1024);
        assert!(big.body.iter().all(|&b| b == b'Z'));

        // Verify schema drift returns exact Wire(SchemaDrift)
        let mut bad_pin = read_entry.schema_blake3;
        bad_pin[0] ^= 0xFF;
        let drift = client
            .exec(read_entry.cap_id, bad_pin, b"note.txt".to_vec(), 9999)
            .await
            .unwrap_err();
        assert!(matches!(
            drift,
            zep_net::NetError::Wire(ErrorCode::SchemaDrift)
        ));

        client.close().await.unwrap();
        tested_transports += 1;
    }
    assert!(tested_transports >= 2);

    // 5. Reconnect as SAME Ed25519 subject and RESUME WAL job_id=1 from byte_offset=8
    let wss_uri = manifest
        .transports
        .iter()
        .find(|t| t.uri.starts_with("zep+wss://"))
        .unwrap()
        .uri
        .clone();
    let mut reconn = zep_net::ZepClient::connect_uri(
        &wss_uri,
        noise_pub,
        &holder,
        &tok_bytes,
        Some(&daemon.cert.cert_der),
    )
    .await
    .unwrap();
    let resumed = reconn.resume(1, 8).await.unwrap();
    assert_eq!(resumed.status, 0);
    assert!(String::from_utf8_lossy(&resumed.body).contains("zep-client-ok"));
    reconn.close().await.unwrap();

    // 6. Different Ed25519 subject must NOT be allowed to RESUME job_id=1
    let other_holder = AuthorityKeypair::generate();
    let other_tok = zep_net::exchange_token_http(
        &base_url,
        &TokenExchangeRequest {
            grant_type: "owner_grant".into(),
            credential: "client-e2e-grant".into(),
            subject_pubkey_hex: hex_encode(&other_holder.public_bytes()),
            requested_caps: vec![1, CAP_PC_READ],
            requested_prefixes: vec![],
            ttl_secs: Some(300),
        },
        None,
    )
    .await
    .unwrap();
    let mut other_cli = zep_net::ZepClient::connect_uri(
        &wss_uri,
        noise_pub,
        &other_holder,
        &decode_hex_vec(&other_tok.token_hex).unwrap(),
        Some(&daemon.cert.cert_der),
    )
    .await
    .unwrap();
    let snoop = other_cli.resume(1, 0).await.unwrap_err();
    assert!(matches!(
        snoop,
        zep_net::NetError::Wire(ErrorCode::ScopeDenied)
    ));
    other_cli.close().await.unwrap();

    daemon.shutdown().await;
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn audit_regression_refuses_non_loopback_http_without_explicit_config() {
    let root = TmpDir::new("bind_refusal");
    let mut cfg = DaemonConfig::local_ephemeral(root.0.clone(), "bind-refusal-secret");
    cfg.services_dir = None;
    cfg.http_addr = "0.0.0.0:0".parse().unwrap();

    match RunningDaemon::start(cfg).await {
        Ok(daemon) => {
            daemon.shutdown().await;
            panic!("non-loopback HTTP bind must be refused without explicit opt-in");
        }
        Err(e) => assert!(
            e.to_string().contains("non-loopback"),
            "unexpected error: {e}"
        ),
    }
}

#[tokio::test]
async fn zepd_enforces_local_policy_and_writes_hash_chained_audit_log() {
    let root = TmpDir::new("policy_audit");
    let policy_file = root.0.join("policy.zep");
    let audit_file = root.0.join("audit.jsonl");
    fs::write(
        &policy_file,
        "default deny\nrule allow_ping allow subject=* cap=1\nrule deny_list deny subject=* cap=2\n",
    )
    .unwrap();

    let mut cfg = DaemonConfig::local_ephemeral(root.0.clone(), "policy-audit-secret");
    cfg.services_dir = None;
    cfg.policy_path = Some(policy_file);
    cfg.audit_log_path = Some(audit_file.clone());
    let daemon = RunningDaemon::start(cfg).await.unwrap();

    let holder = AuthorityKeypair::generate();
    let tok_resp = zep_net::exchange_token_http(
        &format!("http://{}", daemon.http_addr),
        &TokenExchangeRequest {
            grant_type: "owner_grant".into(),
            credential: "policy-audit-secret".into(),
            subject_pubkey_hex: hex_encode(&holder.public_bytes()),
            requested_caps: vec![zep_bridge::CAP_PING, CAP_PC_LIST],
            requested_prefixes: vec![],
            ttl_secs: Some(300),
        },
        None,
    )
    .await
    .unwrap();
    let tok = decode_hex_vec(&tok_resp.token_hex).unwrap();
    let mut cli = zep_net::ZepClient::connect_uri(
        &format!("zep+quic://{}", daemon.quic_addr),
        daemon.noise_pubkey,
        &holder,
        &tok,
        Some(&daemon.cert.cert_der),
    )
    .await
    .unwrap();

    let idx = cli.cap_index().await.unwrap();
    let ping_pin = idx
        .entries
        .iter()
        .find(|e| e.cap_id == zep_bridge::CAP_PING)
        .unwrap()
        .schema_blake3;
    let list_pin = idx
        .entries
        .iter()
        .find(|e| e.cap_id == CAP_PC_LIST)
        .unwrap()
        .schema_blake3;

    // 1. Policy allows ping (cap 1)
    let res = cli
        .exec(zep_bridge::CAP_PING, ping_pin, Vec::new(), 0)
        .await
        .unwrap();
    assert_eq!(res.body, b"pong");

    // 2. Policy explicitly denies pc_list (cap 2) -> ScopeDenied(17)
    let err = cli
        .exec(CAP_PC_LIST, list_pin, b".".to_vec(), 0)
        .await
        .unwrap_err();
    assert!(
        matches!(err, zep_net::NetError::Wire(ErrorCode::ScopeDenied)),
        "expected ScopeDenied from local policy, got {err:?}"
    );
    cli.close().await.unwrap();
    daemon.shutdown().await;

    // 3. Verify structured JSONL audit log recorded both decisions with entry_hash
    let log_text = fs::read_to_string(&audit_file).unwrap();
    let lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 audit records, got:\n{log_text}");
    assert!(lines[0].contains("\"decision\":\"allow_ok\""));
    assert!(lines[1].contains("\"decision\":\"deny\""));
    assert!(lines[0].contains("\"entry_hash\":\""));
    assert!(lines[1].contains("\"prev_hash\":\""));
}

#[tokio::test]
async fn zepd_supports_trusted_issuers_and_oidc_bearer_grant() {
    let root = TmpDir::new("federated_oidc");
    let external_issuer = AuthorityKeypair::generate();
    let mut cfg = DaemonConfig::local_ephemeral(root.0.clone(), "owner-secret-1");
    cfg.services_dir = None;
    cfg.trusted_issuers = vec![external_issuer.public_bytes()];
    cfg.oidc_bearer_secret = Some("oidc-jwt-verified-token-999".into());
    let daemon = RunningDaemon::start(cfg).await.unwrap();

    // 1. Discovery manifest advertises both owner_grant and oidc_bearer
    let methods = &daemon.manifest.auth.as_ref().unwrap().methods;
    assert!(methods.contains(&"owner_grant".to_owned()));
    assert!(methods.contains(&"oidc_bearer".to_owned()));

    // 2. Token exchange via oidc_bearer succeeds
    let oidc_holder = AuthorityKeypair::generate();
    let tok_resp = zep_net::exchange_token_http(
        &format!("http://{}", daemon.http_addr),
        &TokenExchangeRequest {
            grant_type: "oidc_bearer".into(),
            credential: "oidc-jwt-verified-token-999".into(),
            subject_pubkey_hex: hex_encode(&oidc_holder.public_bytes()),
            requested_caps: vec![zep_bridge::CAP_PING],
            requested_prefixes: vec![],
            ttl_secs: Some(300),
        },
        None,
    )
    .await
    .unwrap();
    let oidc_tok = decode_hex_vec(&tok_resp.token_hex).unwrap();
    let mut cli1 = zep_net::ZepClient::connect_uri(
        &format!("zep+quic://{}", daemon.quic_addr),
        daemon.noise_pubkey,
        &oidc_holder,
        &oidc_tok,
        Some(&daemon.cert.cert_der),
    )
    .await
    .unwrap();
    let idx = cli1.cap_index().await.unwrap();
    let ping_pin = idx.entries[0].schema_blake3;
    let res1 = cli1
        .exec(zep_bridge::CAP_PING, ping_pin, Vec::new(), 0)
        .await
        .unwrap();
    assert_eq!(res1.body, b"pong");
    cli1.close().await.unwrap();

    // 3. Offline token minted by federated external_issuer is accepted directly
    let fed_holder = AuthorityKeypair::generate();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let fed_tok = CapabilityToken::mint(
        &external_issuer,
        fed_holder.public_bytes(),
        zep_sec::CapabilityScope {
            cap_ids: vec![zep_bridge::CAP_PING],
            path_prefixes: vec![],
            max_timeout_ms: 5_000,
            max_rate_per_sec: 100,
            expires_at_unix: now + 300,
            delegatable: false,
        },
    )
    .encode();
    let mut cli2 = zep_net::ZepClient::connect_uri(
        &format!("zep+quic://{}", daemon.quic_addr),
        daemon.noise_pubkey,
        &fed_holder,
        &fed_tok,
        Some(&daemon.cert.cert_der),
    )
    .await
    .unwrap();
    let res2 = cli2
        .exec(zep_bridge::CAP_PING, ping_pin, Vec::new(), 0)
        .await
        .unwrap();
    assert_eq!(res2.body, b"pong");
    cli2.close().await.unwrap();

    daemon.shutdown().await;
}
