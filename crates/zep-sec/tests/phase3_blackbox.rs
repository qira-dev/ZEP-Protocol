#![forbid(unsafe_code)]

use zep_sec::{
    hash_schema, verify_schema_pin, AuthorityKeypair, CapabilityScope, CapabilityToken,
    NoiseHandshake, RateLimiter, SecError, StaticKeypair,
};
use zep_wire::{flags, ErrorCode, ExecRequest, FrameHeader, Lane, Opcode};

#[test]
fn end_to_end_noise_ik_e2ee_with_attenuated_ed25519_token_and_pinning() {
    let client_x25519 = StaticKeypair::generate();
    let server_x25519 = StaticKeypair::generate();
    let root_ed = AuthorityKeypair::generate();
    let orch_ed = AuthorityKeypair::generate();
    let sub_ed = AuthorityKeypair::generate();
    let now = 1_800_000_000u64;

    // 1. Noise_IK handshake
    let mut init =
        NoiseHandshake::new_ik_initiator(client_x25519, server_x25519.public_bytes(), b"ZEP/1");
    let mut resp = NoiseHandshake::new_ik_responder(server_x25519, b"ZEP/1");

    let msg1 = init.write_message(b"hello-ik").unwrap();
    assert_eq!(resp.read_message(&msg1).unwrap(), b"hello-ik");
    let msg2 = resp.write_message(b"hello-ik-ack").unwrap();
    assert_eq!(init.read_message(&msg2).unwrap(), b"hello-ik-ack");

    let mut client = init.into_transport().unwrap();
    let mut server = resp.into_transport().unwrap();

    // 2. Root mints token for orchestrator; orchestrator offline-attenuates for subagent
    let root_tok = CapabilityToken::mint(
        &root_ed,
        orch_ed.public_bytes(),
        CapabilityScope {
            cap_ids: vec![1, 2, 3],
            path_prefixes: vec!["/srv/workspace".to_owned()],
            max_timeout_ms: 10_000,
            max_rate_per_sec: 50,
            expires_at_unix: now + 3600,
            delegatable: true,
        },
    );
    let sub_tok = root_tok
        .attenuate(
            &orch_ed,
            CapabilityScope {
                cap_ids: vec![2],
                path_prefixes: vec!["/srv/workspace/projectA".to_owned()],
                max_timeout_ms: 2_000,
                max_rate_per_sec: 5,
                expires_at_unix: now + 300,
                delegatable: false,
            },
            sub_ed.public_bytes(),
        )
        .unwrap();

    // 3. Client sends encrypted AUTH carrying attenuated token
    let (auth_hdr, auth_ct) = client
        .seal_frame(
            Opcode::Auth,
            flags::END_STREAM,
            Lane::Control,
            0,
            1,
            1,
            &sub_tok.encode(),
        )
        .unwrap();
    let auth_pt = server.decrypt_frame(&auth_hdr, &auth_ct).unwrap();
    let decoded_tok = CapabilityToken::decode(&auth_pt).unwrap();
    let verified = decoded_tok
        .verify_chain(&root_ed.public_bytes(), now)
        .unwrap();
    let mut limiter = RateLimiter::new(verified.effective_scope.max_rate_per_sec);

    // 4. Valid encrypted EXEC with matching BLAKE3 schema pin succeeds
    let schema = br#"{"type":"object","required":["path"]}"#;
    let pin = hash_schema(schema);
    let exec_req = ExecRequest {
        cap_id: 2,
        schema_blake3: pin,
        idempotency_key: 42,
        arg: b"/srv/workspace/projectA/file.txt".to_vec(),
    };
    let (exec_hdr, exec_ct) = client
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            1,
            2,
            1,
            &exec_req.encode(),
        )
        .unwrap();
    let exec_pt = server.decrypt_frame(&exec_hdr, &exec_ct).unwrap();
    let req = ExecRequest::decode(&exec_pt).unwrap();
    assert!(verify_schema_pin(&pin, &req.schema_blake3).is_ok());
    assert!(verified
        .authorize_exec(
            req.cap_id,
            Some(std::str::from_utf8(&req.arg).unwrap()),
            Some(1000),
            now
        )
        .is_ok());
    assert!(limiter.check_and_record().is_ok());

    // 5. Replayed encrypted EXEC frame rejected
    let replay_err = server.decrypt_frame(&exec_hdr, &exec_ct).unwrap_err();
    assert_eq!(replay_err.to_wire_code(), ErrorCode::ReplayDetected);

    // 6. Tampered ciphertext rejected
    let (hdr3, mut ct3) = client
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            1,
            3,
            1,
            &exec_req.encode(),
        )
        .unwrap();
    ct3[4] ^= 0x80;
    let tamper_err = server.decrypt_frame(&hdr3, &ct3).unwrap_err();
    assert_eq!(tamper_err.to_wire_code(), ErrorCode::CryptoError);

    // 7. Modified schema hash triggers ERR_SCHEMA_DRIFT
    let mut drifted = pin;
    drifted[0] ^= 0x01;
    let drift_err = verify_schema_pin(&pin, &drifted).unwrap_err();
    assert_eq!(drift_err.to_wire_code(), ErrorCode::SchemaDrift);

    // 8. Subagent cannot further delegate (delegatable = false)
    let deleg_err = sub_tok
        .attenuate(
            &sub_ed,
            CapabilityScope {
                cap_ids: vec![2],
                path_prefixes: vec!["/srv/workspace/projectA".to_owned()],
                max_timeout_ms: 1_000,
                max_rate_per_sec: 2,
                expires_at_unix: now + 60,
                delegatable: false,
            },
            AuthorityKeypair::generate().public_bytes(),
        )
        .unwrap_err();
    assert_eq!(deleg_err, SecError::DelegationDenied);

    // 9. Wire header AD mismatch (epoch altered) fails AEAD
    let (hdr4, ct4) = client
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            1,
            4,
            1,
            b"ok",
        )
        .unwrap();
    let bad_epoch_hdr = FrameHeader::new(
        hdr4.opcode,
        hdr4.flags,
        hdr4.lane,
        hdr4.stream_id,
        hdr4.payload_len,
        hdr4.seq,
        hdr4.epoch + 1,
    );
    assert_eq!(
        server.decrypt_frame(&bad_epoch_hdr, &ct4),
        Err(SecError::AeadFailed)
    );
}
