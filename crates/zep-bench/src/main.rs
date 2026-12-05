#[cfg(target_os = "linux")]
mod extended_bench;
#[cfg(target_os = "linux")]
mod linux_bench;

#[cfg(target_os = "linux")]
fn main() {
    linux_bench::run_main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    use zep_core::{FlowController, PriorityScheduler};
    use zep_sec::{
        AuthorityKeypair, CapabilityScope, CapabilityToken, NoiseHandshake, StaticKeypair,
    };
    use zep_wire::{flags, Lane, Opcode};

    println!(
        "ZEP Cross-Platform Verification ({} / {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let c_kp = StaticKeypair::generate();
    let s_kp = StaticKeypair::generate();
    let mut init = NoiseHandshake::new_ik_initiator(c_kp, s_kp.public_bytes(), b"ZEP/1");
    let mut resp = NoiseHandshake::new_ik_responder(s_kp, b"ZEP/1");
    let m1 = init.write_message(b"hello").unwrap();
    assert_eq!(resp.read_message(&m1).unwrap(), b"hello");
    let m2 = resp.write_message(b"ack").unwrap();
    assert_eq!(init.read_message(&m2).unwrap(), b"ack");
    let mut c_sess = init.into_transport().unwrap();
    let mut s_sess = resp.into_transport().unwrap();

    let (hdr, ct) = c_sess
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            1,
            1,
            1,
            b"ping",
        )
        .unwrap();
    assert_eq!(s_sess.decrypt_frame(&hdr, &ct).unwrap(), b"ping");
    println!("  [PASS] Noise_IK X25519 + ChaCha20-Poly1305 + BLAKE3 E2EE");

    let root = AuthorityKeypair::generate();
    let holder = AuthorityKeypair::generate();
    let tok = CapabilityToken::mint(
        &root,
        holder.public_bytes(),
        CapabilityScope {
            cap_ids: vec![1],
            path_prefixes: vec![],
            max_timeout_ms: 1000,
            max_rate_per_sec: 100,
            expires_at_unix: u64::MAX / 2,
            delegatable: false,
        },
    );
    let vc = CapabilityToken::decode(&tok.encode())
        .unwrap()
        .verify_chain(&root.public_bytes(), 1_700_000_000)
        .unwrap();
    assert!(vc.authorize_exec(1, None, None, 1_700_000_000).is_ok());
    println!("  [PASS] Ed25519 zep-cap capability token verification");

    let mut fc = FlowController::with_defaults();
    fc.consume(1, 65536).unwrap();
    let mut sched = PriorityScheduler::new();
    sched.enqueue(Lane::BulkStream, "bulk");
    sched.enqueue(Lane::Control, "cancel");
    assert_eq!(sched.dequeue(), Some((Lane::Control, "cancel")));
    println!("  [PASS] Credit FlowController + 4-Lane PriorityScheduler");
}
