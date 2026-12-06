#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zep_bridge::{CAP_PC_LIST, CAP_PC_READ, CAP_PC_WRITE};
use zep_daemon::{DaemonConfig, RunningDaemon};
use zep_net::{
    decode_hex_vec, discover_local_services, hex_encode, QuicClientEndpoint, TokenExchangeRequest,
    TokenExchangeResponse, WsTransport, ZepDiscoveryManifest, ZepTransport, TOKEN_EXCHANGE_PATH,
    WELL_KNOWN_PATH,
};
use zep_sec::{sign_approval, AuthorityKeypair, NoiseHandshake, StaticKeypair};
use zep_wire::{
    flags, ApprovalReqPayload, CapIndexPayload, DagStep, ErrorCode, ErrorPayload, EventPayload,
    ExecDagRequest, ExecRequest, Lane, Opcode, ResultPayload, SubscribePayload,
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

async fn http_req(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let txt = String::from_utf8(out).unwrap();
    txt.split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or(txt)
}

#[tokio::test]
async fn zepd_discovery_token_exchange_quic_0rtt_wss_pubsub_and_approval() {
    let root = TmpDir::new("root");
    let svc_dir = TmpDir::new("services");
    fs::write(root.0.join("hello.txt"), "hello-from-zepd-v4").unwrap();

    let owner_approval = AuthorityKeypair::generate();
    let mut cfg = DaemonConfig::local_ephemeral(root.0.clone(), "super-grant-secret");
    cfg.services_dir = Some(svc_dir.0.clone());
    cfg.owner_approval_pubkey = Some(owner_approval.public_bytes());
    cfg.approval_required_caps = vec![CAP_PC_WRITE];

    let daemon = RunningDaemon::start(cfg).await.unwrap();

    // 1. Verify local zero-config auto-discovery
    let locals = discover_local_services(&svc_dir.0).unwrap();
    assert_eq!(locals.len(), 1);
    assert_eq!(
        locals[0].noise_static_pubkey,
        hex_encode(&daemon.noise_pubkey)
    );

    // 2. Fetch `GET /.well-known/zep.json`
    let manifest_raw = http_req(
        daemon.http_addr,
        &format!("GET {WELL_KNOWN_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    )
    .await;
    let manifest = ZepDiscoveryManifest::from_json(&manifest_raw).unwrap();
    assert_eq!(manifest.noise_pubkey_bytes().unwrap(), daemon.noise_pubkey);

    // 3. Exchange grant at `POST /zep/token` for Ed25519 `zep-cap` token
    let client_auth = AuthorityKeypair::generate();
    let ex_req = serde_json::to_string(&TokenExchangeRequest {
        grant_type: "owner_grant".into(),
        credential: "super-grant-secret".into(),
        subject_pubkey_hex: hex_encode(&client_auth.public_bytes()),
        requested_caps: vec![CAP_PC_LIST, CAP_PC_READ, CAP_PC_WRITE],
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

    // 4. Connect via QUIC (1-RTT warms ticket, 2nd connect verifies 0-RTT!) with ZEP-Canon codec
    let qep = QuicClientEndpoint::new(&daemon.cert.cert_der).unwrap();
    let c1 = qep.connect(daemon.quic_addr, "localhost").await.unwrap();
    run_client_flow(c1, daemon.noise_pubkey, &token_bytes, &owner_approval).await;

    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let (c2, used_0rtt) = qep
        .connect_0rtt(daemon.quic_addr, "localhost")
        .await
        .unwrap();
    assert!(used_0rtt, "expected QUIC 0-RTT reconnect against zepd");
    run_client_flow(c2, daemon.noise_pubkey, &token_bytes, &owner_approval).await;

    // 5. Connect via `zep+wss://` (Cloudflare Tunnel compatible binary WebSocket)
    let ws = WsTransport::connect(daemon.wss_addr, "localhost", &daemon.cert.cert_der)
        .await
        .unwrap();
    run_client_flow(ws, daemon.noise_pubkey, &token_bytes, &owner_approval).await;

    daemon.shutdown().await;
    assert!(discover_local_services(&svc_dir.0).unwrap().is_empty());
}

async fn run_client_flow<T: ZepTransport>(
    mut cli: T,
    server_noise_pub: [u8; 32],
    token_bytes: &[u8],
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

    // AUTH with exchanged zep-cap token
    let seq = cli.next_seq();
    let (h, ct) = sess
        .seal_frame(
            Opcode::Auth,
            flags::END_STREAM,
            Lane::Control,
            0,
            seq,
            1,
            token_bytes,
        )
        .unwrap();
    cli.send_raw_frame(&h, &ct).await.unwrap();
    let r = cli.recv_frame().await.unwrap();
    assert_eq!(sess.decrypt_frame(&r.header, &r.payload).unwrap(), b"OK");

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

    // EXEC pc_read over ZEP-Canon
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

    // SUBSCRIBE -> EVENT push verification
    let sub = SubscribePayload {
        sub_id: 5,
        unsubscribe: false,
        uri: "file:///workspace/hello.txt".into(),
    }
    .encode_canon();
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

    // Sensitive CAP_PC_WRITE triggers cryptographic APPROVAL_REQ -> owner signs APPROVAL_RESP -> executes!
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
    let aresp = sign_approval(owner_approval, &areq, true, exp).encode_canon();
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
    let deny_resp = sign_approval(owner_approval, &areq2, false, exp).encode_canon();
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
