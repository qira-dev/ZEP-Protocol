#![forbid(unsafe_code)]

//! Deterministic ZEP v4.0 Golden Binary Test Vectors (`spec/vectors/*.bin`).
//!
//! These vectors are normative cross-language fixtures shared by Rust (`zep-wire`),
//! Python (`sdks/python`), TypeScript/Node (`sdks/typescript`), and C/C++ (`zep-ffi`).
//! Any conforming encoder MUST produce the exact same bytes.

use std::fs;
use std::path::PathBuf;
use zep_wire::{
    flags, ApprovalReqPayload, ApprovalRespPayload, CapIndexEntry, CapIndexPayload,
    CapSchemaResponse, ContentPart, DagStep, ErrorCode, EventPayload, ExecDagRequest, ExecRequest,
    FrameHeader, Lane, MediaType, Opcode, ProgressPayload, ResultPayload, SubscribePayload,
    TypedResultPayload,
};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("vectors")
}

fn check_or_write(name: &str, actual: &[u8]) {
    let dir = vectors_dir();
    let path = dir.join(name);
    if std::env::var("ZEP_REGEN_VECTORS").as_deref() == Ok("1") {
        fs::create_dir_all(&dir).expect("create spec/vectors");
        fs::write(&path, actual).expect("write golden vector");
        return;
    }
    let expected = fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "missing golden vector {} ({e}); run with ZEP_REGEN_VECTORS=1 to generate",
            path.display()
        )
    });
    assert_eq!(
        actual,
        expected.as_slice(),
        "golden vector mismatch for {name}"
    );
}

#[test]
fn verify_all_v4_golden_binary_vectors() {
    // 1. 32-byte FrameHeader (valid)
    let hdr = FrameHeader::new(
        Opcode::Exec,
        flags::E2EE | flags::END_STREAM | flags::CODEC_CANON,
        Lane::ToolCall,
        7,
        512,
        42,
        3,
    );
    let hdr_bytes = hdr.encode();
    check_or_write("header_exec.bin", &hdr_bytes);
    assert_eq!(FrameHeader::decode(&hdr_bytes).unwrap(), hdr);

    // 2. 32-byte FrameHeader with corrupted CRC32C
    let mut bad_hdr = hdr_bytes;
    bad_hdr[31] ^= 0xFF;
    check_or_write("header_bad_crc.bin", &bad_hdr);
    assert_eq!(FrameHeader::decode(&bad_hdr), Err(ErrorCode::BadCrc));

    // 3. CAP_INDEX (ZEP-Canon)
    let cap_index = CapIndexPayload {
        entries: vec![
            CapIndexEntry {
                cap_id: 1,
                name: "ping".into(),
                tags: "health,core".into(),
                schema_blake3: [0x11; 32],
            },
            CapIndexEntry {
                cap_id: 2,
                name: "read_file".into(),
                tags: "fs,read".into(),
                schema_blake3: [0x22; 32],
            },
        ],
    };
    let cap_index_bytes = cap_index.try_encode_canon().unwrap();
    check_or_write("cap_index_canon.bin", &cap_index_bytes);
    assert_eq!(
        CapIndexPayload::decode_canon(&cap_index_bytes).unwrap(),
        cap_index
    );

    // 4. CAP_SCHEMA (ZEP-Canon)
    let cap_schema = CapSchemaResponse {
        cap_id: 2,
        schema_blake3: [0x22; 32],
        schema_bytes: br#"{"type":"object"}"#.to_vec(),
    };
    let cap_schema_bytes = cap_schema.encode_canon();
    check_or_write("cap_schema_canon.bin", &cap_schema_bytes);
    assert_eq!(
        CapSchemaResponse::decode_canon(&cap_schema_bytes).unwrap(),
        cap_schema
    );

    // 5. EXEC (ZEP-Canon)
    let exec_req = ExecRequest {
        cap_id: 2,
        schema_blake3: [0x22; 32],
        idempotency_key: 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10,
        arg: b"README.md".to_vec(),
    };
    let exec_bytes = exec_req.encode_canon();
    check_or_write("exec_canon.bin", &exec_bytes);
    assert_eq!(ExecRequest::decode_canon(&exec_bytes).unwrap(), exec_req);

    // 6. EXEC_DAG (ZEP-Canon)
    let dag_req = ExecDagRequest {
        idempotency_key: 0xfeed_face_cafe_babe_0000_0000_0000_0001,
        steps: vec![
            DagStep {
                cap_id: 2,
                schema_blake3: [0x22; 32],
                arg: b"Cargo.toml".to_vec(),
            },
            DagStep {
                cap_id: 5,
                schema_blake3: [0x55; 32],
                arg: b"$PREV".to_vec(),
            },
        ],
    };
    let dag_bytes = dag_req.encode_canon();
    check_or_write("exec_dag_canon.bin", &dag_bytes);
    assert_eq!(ExecDagRequest::decode_canon(&dag_bytes).unwrap(), dag_req);

    // 7. RESULT (ZEP-Canon)
    let res = ResultPayload {
        status: 0,
        body: b"pong".to_vec(),
    };
    let res_bytes = res.encode_canon();
    check_or_write("result_canon.bin", &res_bytes);
    assert_eq!(ResultPayload::decode_canon(&res_bytes).unwrap(), res);

    // 8. TypedResultPayload multimodal (ZEP-Canon)
    let typed = TypedResultPayload {
        status: 0,
        parts: vec![
            ContentPart::text("captured 1920x1080"),
            ContentPart::binary(
                MediaType::ImagePng,
                vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
            ),
        ],
    };
    let typed_bytes = typed.encode_canon();
    check_or_write("typed_result_canon.bin", &typed_bytes);
    assert_eq!(
        TypedResultPayload::decode_canon(&typed_bytes).unwrap(),
        typed
    );

    // 9. PROGRESS (ZEP-Canon)
    let progress = ProgressPayload {
        stream_id: 7,
        completed: 75,
        total: 100,
        stage: "indexing".into(),
    };
    let progress_bytes = progress.try_encode_canon().unwrap();
    check_or_write("progress_canon.bin", &progress_bytes);
    assert_eq!(
        ProgressPayload::decode_canon(&progress_bytes).unwrap(),
        progress
    );

    // 10. SUBSCRIBE (ZEP-Canon)
    let sub = SubscribePayload {
        sub_id: 11,
        unsubscribe: false,
        uri: "file:///workspace/*".into(),
    };
    let sub_bytes = sub.try_encode_canon().unwrap();
    check_or_write("subscribe_canon.bin", &sub_bytes);
    assert_eq!(SubscribePayload::decode_canon(&sub_bytes).unwrap(), sub);

    // 11. EVENT (ZEP-Canon)
    let ev = EventPayload {
        sub_id: 11,
        revision: 4,
        media_type: MediaType::Json,
        uri: "file:///workspace/a.rs".into(),
        data: br#"{"event":"modified"}"#.to_vec(),
    };
    let ev_bytes = ev.try_encode_canon().unwrap();
    check_or_write("event_canon.bin", &ev_bytes);
    assert_eq!(EventPayload::decode_canon(&ev_bytes).unwrap(), ev);

    // 12. APPROVAL_REQ (ZEP-Canon)
    let app_req = ApprovalReqPayload {
        approval_id: 9001,
        cap_id: 6,
        args_blake3: [0xAB; 32],
        summary: "write_file Cargo.toml".into(),
    };
    let app_req_bytes = app_req.try_encode_canon().unwrap();
    check_or_write("approval_req_canon.bin", &app_req_bytes);
    assert_eq!(
        ApprovalReqPayload::decode_canon(&app_req_bytes).unwrap(),
        app_req
    );

    // 13. APPROVAL_RESP (ZEP-Canon, fixed 113 bytes)
    let app_resp = ApprovalRespPayload {
        approval_id: 9001,
        approved: true,
        expires_at_unix: 1_900_000_000,
        approver_pubkey: [0x33; 32],
        signature: [0x44; 64],
    };
    let app_resp_bytes = app_resp.encode_canon();
    check_or_write("approval_resp_canon.bin", &app_resp_bytes);
    assert_eq!(
        ApprovalRespPayload::decode_canon(&app_resp_bytes).unwrap(),
        app_resp
    );
}
