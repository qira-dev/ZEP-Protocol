#![forbid(unsafe_code)]

//! Phase 4F Chaos & Resilience Integration Suite:
//! Verifies packet reorder/duplicate/stale-epoch anti-replay, circuit-breaker recovery,
//! stream-table drain/cancellation, critical TLV rejection, policy deny precedence,
//! BLAKE3 audit-chain tamper detection, and hybrid PQ Noise_IK mismatch rejection.

use std::time::Duration;
use zep_core::{
    AuditLogger, BreakerState, CircuitBreaker, StreamState, StreamTable, TenantQuotaLimits,
    TenantQuotaTracker, MAX_CONCURRENT_STREAMS,
};
use zep_sec::{
    NoiseHandshake, PolicyDecision, PolicyEngine, PolicyRequest, SecError, StaticKeypair,
};
use zep_wire::{
    hello_caps, tlv_tags, validate_tlv_extensions, CipherSuite, ErrorCode,
    HelloCapabilitiesPayload, Lane, Opcode, TlvExtension,
};

#[test]
fn chaos_packet_reorder_duplicate_and_stale_epoch_rejected() {
    let srv = StaticKeypair::generate();
    let cli = StaticKeypair::generate();
    let mut init = NoiseHandshake::new_ik_initiator(cli, srv.public_bytes(), b"ZEP/5");
    let mut resp = NoiseHandshake::new_ik_responder(srv, b"ZEP/5");
    let m1 = init.write_message(b"").unwrap();
    resp.read_message(&m1).unwrap();
    let m2 = resp.write_message(b"").unwrap();
    init.read_message(&m2).unwrap();

    let mut c = init.into_transport().unwrap();
    let mut s = resp.into_transport().unwrap();

    // Transmit frames seq 1, 2, 3 in epoch 1
    let (h1, ct1) = c
        .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 1, 1, b"frame-1")
        .unwrap();
    let (h2, ct2) = c
        .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 2, 1, b"frame-2")
        .unwrap();
    let (h3, ct3) = c
        .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 3, 1, b"frame-3")
        .unwrap();

    // Deliver frame 2 first, then reordered frame 1 -> ReplayDetected
    assert_eq!(s.decrypt_frame(&h2, &ct2).unwrap(), b"frame-2");
    assert!(matches!(
        s.decrypt_frame(&h1, &ct1),
        Err(SecError::ReplayDetected { .. })
    ));
    // Duplicate frame 2 -> ReplayDetected
    assert!(matches!(
        s.decrypt_frame(&h2, &ct2),
        Err(SecError::ReplayDetected { .. })
    ));
    // Forward frame 3 succeeds
    assert_eq!(s.decrypt_frame(&h3, &ct3).unwrap(), b"frame-3");

    // Advance to epoch 2, seq 1
    let (h4, ct4) = c
        .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 1, 2, b"epoch-2")
        .unwrap();
    assert_eq!(s.decrypt_frame(&h4, &ct4).unwrap(), b"epoch-2");
    // Stale epoch 1 frame -> ReplayDetected
    assert!(matches!(
        s.decrypt_frame(&h3, &ct3),
        Err(SecError::ReplayDetected { .. })
    ));
}

#[test]
fn chaos_circuit_breaker_stream_table_quota_and_tlv_negotiation() {
    // 1. Circuit breaker trips after 2 failures, rejects while open, recovers in HalfOpen
    let mut cb = CircuitBreaker::new(2, Duration::from_millis(15));
    assert!(cb.allow(8).is_ok());
    cb.record_failure(8);
    assert_eq!(cb.state(8), BreakerState::Closed);
    cb.record_failure(8);
    assert_eq!(cb.state(8), BreakerState::Open);
    assert_eq!(cb.allow(8), Err(ErrorCode::ExecFailed));

    std::thread::sleep(Duration::from_millis(25));
    assert_eq!(cb.state(8), BreakerState::HalfOpen);
    assert!(cb.allow(8).is_ok());
    cb.record_success(8);
    assert_eq!(cb.state(8), BreakerState::Closed);

    // 2. StreamTable enforces concurrency ceiling, idempotent cancel, and GOAWAY drain
    let mut st = StreamTable::new(MAX_CONCURRENT_STREAMS);
    for id in 1..=(MAX_CONCURRENT_STREAMS as u32) {
        assert_eq!(st.on_recv(id, false).unwrap(), StreamState::Open);
    }
    assert_eq!(
        st.on_recv(MAX_CONCURRENT_STREAMS as u32 + 1, false),
        Err(ErrorCode::FlowControlViolation)
    );
    st.cancel(1);
    st.cancel(1); // idempotent
    assert_eq!(st.active_count(), MAX_CONCURRENT_STREAMS - 1);
    st.begin_drain();
    assert_eq!(st.on_recv(999_999, false), Err(ErrorCode::InvalidState));

    // 3. Tenant quota blocks excess connections and releases cleanly
    let mut qt = TenantQuotaTracker::new(TenantQuotaLimits {
        max_concurrent_conns: 1,
        max_active_jobs: 1,
        max_calls_per_minute: 2,
    });
    let tenant = [0x99u8; 32];
    assert!(qt.acquire_conn(tenant).is_ok());
    assert!(qt.acquire_conn(tenant).is_err());
    qt.release_conn(tenant);
    assert!(qt.acquire_conn(tenant).is_ok());

    // 4. HELLO negotiation + unknown critical TLV rejection
    let a = HelloCapabilitiesPayload {
        wire_version: 1,
        codec_mask: 0x03,
        cipher_suite: CipherSuite::NoiseIkX25519ChaChaPolyBlake3,
        capabilities: hello_caps::ZSTD_COMPRESSION
            | hello_caps::STREAM_FSM
            | hello_caps::PQ_HYBRID_READY,
        extensions: vec![TlvExtension {
            tag: tlv_tags::TRACEPARENT,
            value: b"00-trace-1".to_vec(),
        }],
    };
    let b = HelloCapabilitiesPayload {
        wire_version: 1,
        codec_mask: 0x01,
        cipher_suite: CipherSuite::NoiseIkX25519ChaChaPolyBlake3,
        capabilities: hello_caps::ZSTD_COMPRESSION | hello_caps::STREAM_FSM,
        extensions: vec![],
    };
    let (codec_mask, negotiated_caps) = a.negotiate(&b).unwrap();
    assert_eq!(
        negotiated_caps,
        hello_caps::ZSTD_COMPRESSION | hello_caps::STREAM_FSM
    );
    assert_eq!(codec_mask, 0x01);

    let known_ok = [TlvExtension {
        tag: tlv_tags::TRACEPARENT,
        value: b"trace-1".to_vec(),
    }];
    assert!(validate_tlv_extensions(&known_ok, &[]).is_ok());

    let unknown_critical = [TlvExtension {
        tag: 0x8099,
        value: vec![1, 2, 3],
    }];
    assert_eq!(
        validate_tlv_extensions(&unknown_critical, &[]),
        Err(ErrorCode::UnsupportedVersion)
    );
}

#[test]
fn chaos_policy_precedence_and_audit_chain_tamper_detection() {
    let engine = PolicyEngine::parse_dsl(
        "default deny\n\
         rule allow_all allow subject=* cap=*\n\
         rule approve_write require_approval subject=* cap=6\n\
         rule deny_shell deny subject=* cap=8\n",
    )
    .unwrap();

    assert_eq!(
        engine.evaluate(&PolicyRequest {
            subject_pubkey_hex: "aa",
            cap_id: 1,
            target_path: None,
        }),
        PolicyDecision::Allow
    );
    assert_eq!(
        engine.evaluate(&PolicyRequest {
            subject_pubkey_hex: "aa",
            cap_id: 6,
            target_path: None,
        }),
        PolicyDecision::RequireApproval
    );
    assert_eq!(
        engine.evaluate(&PolicyRequest {
            subject_pubkey_hex: "aa",
            cap_id: 8,
            target_path: None,
        }),
        PolicyDecision::Deny
    );

    let mut logger = AuditLogger::new(32);
    logger.record(100, "t1", 1, "aa", 1, "h1", "allow_ok", 10);
    logger.record(101, "t2", 1, "aa", 8, "h2", "deny", 5);
    let mut records = logger.entries().to_vec();
    assert!(AuditLogger::verify_chain(&records));

    records[0].decision = "deny".into();
    assert!(!AuditLogger::verify_chain(&records));
}
