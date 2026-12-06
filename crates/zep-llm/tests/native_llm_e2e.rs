#![forbid(unsafe_code)]

use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use zep_bridge::{PcNativeWorker, CAP_PC_READ, CAP_PC_WRITE};
use zep_core::CapRegistry;
use zep_llm::{
    ApprovalDecision, LlmProvider, LlmToolCall, LlmTurnResponse, MockLlmDriver, ProjectionMode,
    ProviderProjection, ZepAgentLoop,
};
use zep_net::hex_encode;
use zep_sec::{sign_approval, AuthorityKeypair};

struct TmpDir(PathBuf);
impl TmpDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("zep_llm_{name}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(fs::canonicalize(&p).unwrap())
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fifty_tool_catalog_saves_over_85_percent_tokens_across_all_providers() {
    let mut reg = CapRegistry::new();
    for i in 1..=50u32 {
        let schema = format!(
            r#"{{"type":"object","description":"Enterprise tool #{i} performing structured workflow operations with validation","required":["target","mode"],"properties":{{"target":{{"type":"string","description":"Resource identifier"}},"mode":{{"type":"string","enum":["fast","safe","strict"]}},"limit":{{"type":"integer","default":50}}}}}}"#
        );
        reg.register(
            i,
            format!("enterprise_tool_{i}"),
            "ops,auto",
            schema.into_bytes(),
        );
    }

    for provider in [
        LlmProvider::Gemini,
        LlmProvider::Anthropic,
        LlmProvider::OpenAi,
    ] {
        let direct = ProviderProjection::build_tools(&reg, provider, ProjectionMode::Direct);
        let prog = ProviderProjection::build_tools(&reg, provider, ProjectionMode::default());
        let direct_bytes = serde_json::to_string(&direct).unwrap().len();
        let prog_bytes = serde_json::to_string(&prog).unwrap().len();
        let saved_pct = (1.0 - (prog_bytes as f64 / direct_bytes as f64)) * 100.0;
        assert!(
            saved_pct > 85.0,
            "provider {:?} saved only {saved_pct:.1}% ({prog_bytes} vs {direct_bytes})",
            provider
        );
    }
}

#[tokio::test]
async fn gemini_native_zero_mcp_multimodal_png_and_approval_gate() {
    let tmp = TmpDir::new("gemini");
    let png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02];
    fs::write(tmp.0.join("screen.png"), &png).unwrap();

    let worker = PcNativeWorker::new(&tmp.0);
    let read_pin = hex_encode(
        &worker
            .registry()
            .schema_response(CAP_PC_READ)
            .unwrap()
            .schema_blake3,
    );
    let write_pin = hex_encode(
        &worker
            .registry()
            .schema_response(CAP_PC_WRITE)
            .unwrap()
            .schema_blake3,
    );

    let owner = AuthorityKeypair::generate();
    let owner_clone = owner.clone();

    let driver = MockLlmDriver::new(
        LlmProvider::Gemini,
        vec![
            // Turn 1: Gemini reads PNG natively via zep_run_dag with BLAKE3 pin
            LlmTurnResponse {
                text: None,
                tool_calls: vec![LlmToolCall {
                    id: "g1".into(),
                    name: "zep_run_dag".into(),
                    arguments: json!({
                        "steps": [{
                            "cap_id": CAP_PC_READ,
                            "schema_blake3": read_pin,
                            "arg": "screen.png"
                        }]
                    }),
                }],
            },
            // Turn 2: Gemini attempts sensitive pc_write -> triggers Ed25519 approval gate
            LlmTurnResponse {
                text: None,
                tool_calls: vec![LlmToolCall {
                    id: "g2".into(),
                    name: "zep_run_dag".into(),
                    arguments: json!({
                        "steps": [{
                            "cap_id": CAP_PC_WRITE,
                            "schema_blake3": write_pin,
                            "arg": { "path": "note.txt", "content": "native-zep-ok" }
                        }]
                    }),
                }],
            },
            // Turn 3: Final text answer
            LlmTurnResponse {
                text: Some("Read screenshot and saved note natively via ZEP.".into()),
                tool_calls: vec![],
            },
        ],
    );

    let mut agent = ZepAgentLoop::new(driver, worker, ProjectionMode::default())
        .with_approval_gate(
            owner.public_bytes(),
            Box::new(move |req| {
                let exp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 60;
                ApprovalDecision::Signed(sign_approval(&owner_clone, req, true, exp))
            }),
        );

    let metrics = agent
        .run_turn("Inspect screen.png and save note.txt")
        .await
        .unwrap();
    assert_eq!(metrics.llm_turns, 3);
    assert_eq!(metrics.zep_calls, 2);
    assert!(metrics.used_progressive_mode);
    assert!(metrics.final_text.contains("native"));
    assert_eq!(
        fs::read_to_string(tmp.0.join("note.txt")).unwrap(),
        "native-zep-ok"
    );

    // Verify Gemini received native inlineData with image/png (zero MCP!)
    let turn2_msgs = &agent.driver().observed_messages[1];
    let serialized = serde_json::to_string(turn2_msgs).unwrap();
    assert!(
        serialized.contains("\"inlineData\""),
        "expected Gemini inlineData: {serialized}"
    );
    assert!(serialized.contains("\"image/png\""));
}

#[tokio::test]
async fn forged_approval_blocks_sensitive_pc_write_on_anthropic_and_openai() {
    let tmp = TmpDir::new("forged");
    let worker = PcNativeWorker::new(&tmp.0);
    let write_pin = hex_encode(
        &worker
            .registry()
            .schema_response(CAP_PC_WRITE)
            .unwrap()
            .schema_blake3,
    );

    let real_owner = AuthorityKeypair::generate();
    let attacker = AuthorityKeypair::generate();

    for provider in [LlmProvider::Anthropic, LlmProvider::OpenAi] {
        let atk = attacker.clone();
        let driver = MockLlmDriver::new(
            provider,
            vec![
                LlmTurnResponse {
                    text: None,
                    tool_calls: vec![LlmToolCall {
                        id: "c1".into(),
                        name: "zep_run_dag".into(),
                        arguments: json!({
                            "steps": [{
                                "cap_id": CAP_PC_WRITE,
                                "schema_blake3": write_pin,
                                "arg": { "path": "pwned.txt", "content": "evil" }
                            }]
                        }),
                    }],
                },
                LlmTurnResponse {
                    text: Some("Blocked as expected.".into()),
                    tool_calls: vec![],
                },
            ],
        );

        let mut agent = ZepAgentLoop::new(
            driver,
            PcNativeWorker::new(&tmp.0),
            ProjectionMode::Progressive,
        )
        .with_approval_gate(
            real_owner.public_bytes(),
            Box::new(move |req| {
                let exp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 60;
                ApprovalDecision::Signed(sign_approval(&atk, req, true, exp))
            }),
        );

        let _ = agent.run_turn("write file").await.unwrap();
        assert!(
            !tmp.0.join("pwned.txt").exists(),
            "forged approval must NOT write file"
        );
        let last_msgs =
            serde_json::to_string(agent.driver().observed_messages.last().unwrap()).unwrap();
        assert!(
            last_msgs.contains("ApprovalDenied(20)"),
            "expected ApprovalDenied: {last_msgs}"
        );
    }
}
