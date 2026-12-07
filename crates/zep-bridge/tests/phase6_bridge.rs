#![forbid(unsafe_code)]

use serde_json::{json, Value};
use zep_bridge::{
    import_mcp_tools_json, import_utcp_manifest_json, McpInboundBridge, PcNativeWorker,
};
use zep_core::CapRegistry;

#[test]
fn inbound_mcp_bridge_progressive_discovery_dag_and_schema_pinning() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let worker = PcNativeWorker::new(repo_root);
    let mut bridge = McpInboundBridge::new(worker);

    // 1. initialize
    let init = bridge.handle_jsonrpc(&json!({"jsonrpc":"2.0","id":1,"method":"initialize"}));
    assert_eq!(init["result"]["serverInfo"]["name"], "zep-bridge");

    // 2. tools/list returns ONLY 3 lean progressive tools
    let list = bridge.handle_jsonrpc(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 3);
    let bridge_catalog_bytes = serde_json::to_string(tools).unwrap().len();

    // Verify >85% token reduction vs a realistic 50-tool MCP catalog (~400 bytes/tool = 20,000 B)
    let legacy_50_tool_bytes = 50 * 400usize;
    let reduction_pct = (1.0 - (bridge_catalog_bytes as f64 / legacy_50_tool_bytes as f64)) * 100.0;
    assert!(
        reduction_pct > 85.0,
        "expected >85% token reduction, got {reduction_pct:.1}%"
    );

    // 3. zep_discover returns compact CAP_INDEX with BLAKE3 pins
    let disc = bridge.handle_jsonrpc(&json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"zep_discover","arguments":{"query":"fs"}}
    }));
    let disc_txt = disc["result"]["content"][0]["text"].as_str().unwrap();
    let entries: Vec<Value> = serde_json::from_str(disc_txt).unwrap();
    assert!(entries.len() >= 3);
    let read_entry = entries.iter().find(|e| e["name"] == "pc_read").unwrap();
    let read_cap_id = read_entry["cap_id"].as_u64().unwrap();
    let read_pin = read_entry["schema_blake3"].as_str().unwrap().to_owned();

    // 4. zep_schema fetches full schema on-demand
    let schema = bridge.handle_jsonrpc(&json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"zep_schema","arguments":{"cap_id":read_cap_id}}
    }));
    assert!(schema["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("required"));

    // 5. zep_exec executes pc_read with valid BLAKE3 pin
    let exec_ok = bridge.handle_jsonrpc(&json!({
        "jsonrpc":"2.0","id":5,"method":"tools/call",
        "params":{
            "name":"zep_exec",
            "arguments":{
                "idempotency_key": 77,
                "steps":[
                    {"cap_id": read_cap_id, "schema_blake3": read_pin, "arg": "README.md"}
                ]
            }
        }
    }));
    assert!(exec_ok["result"]["isError"].is_null());
    let out_txt = exec_ok["result"]["content"][0]["text"].as_str().unwrap();
    assert!(out_txt.contains("ZEP"));

    // 6. zep_exec rejects tampered BLAKE3 schema pin (SchemaDrift)
    let bad_pin = "0000000000000000000000000000000000000000000000000000000000000000";
    let exec_drift = bridge.handle_jsonrpc(&json!({
        "jsonrpc":"2.0","id":6,"method":"tools/call",
        "params":{
            "name":"zep_exec",
            "arguments":{
                "steps":[
                    {"cap_id": read_cap_id, "schema_blake3": bad_pin, "arg": "README.md"}
                ]
            }
        }
    }));
    assert_eq!(exec_drift["result"]["isError"], true);
    assert!(exec_drift["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("SchemaDrift"));

    // 7. Sandbox escape (OS temp dir outside repo root) blocked on Linux, macOS & Windows
    let outside_dir = std::env::temp_dir().to_string_lossy().into_owned();
    let exec_escape = bridge.handle_jsonrpc(&json!({
        "jsonrpc":"2.0","id":7,"method":"tools/call",
        "params":{
            "name":"zep_exec",
            "arguments":{
                "steps":[
                    {"cap_id": read_cap_id, "schema_blake3": read_pin, "arg": outside_dir}
                ]
            }
        }
    }));
    assert_eq!(exec_escape["result"]["isError"], true);
    assert!(exec_escape["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("escapes sandbox root"));
}

#[test]
fn outbound_adapters_import_mcp_and_utcp_manifests() {
    let mut reg = CapRegistry::new();

    let mcp_json = r#"{
        "tools": [
            {"name": "github_list_prs", "description": "List pull requests via HTTP API", "inputSchema": {"type": "object"}},
            {"name": "fs_search", "description": "Search files on disk", "inputSchema": {"type": "object"}}
        ]
    }"#;
    let mcp_sum = import_mcp_tools_json(mcp_json, &mut reg, 100).unwrap();
    assert_eq!(mcp_sum.imported_count, 2);

    let utcp_json = r#"{
        "manual_version": "1.0.0",
        "tools": [
            {"name": "weather_forecast", "description": "Fetch weather", "tags": ["weather", "api"], "inputs": {"city": "string"}}
        ]
    }"#;
    let utcp_sum = import_utcp_manifest_json(utcp_json, &mut reg, 200).unwrap();
    assert_eq!(utcp_sum.imported_count, 1);

    let idx = reg.index_payload();
    assert_eq!(idx.entries.len(), 3);
    let schema100 = reg.schema_response(100).unwrap();
    let parsed100: Value = serde_json::from_slice(&schema100.schema_bytes).unwrap();
    assert_eq!(parsed100, json!({"type": "object"}));
    assert!(reg.schema_response(200).is_ok());

    // JSON-RPC 2.0 notifications (without "id") MUST return None, not a response!
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let mut bridge = McpInboundBridge::new(PcNativeWorker::new(repo_root));
    assert!(bridge
        .handle_jsonrpc_opt(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .is_none());
}

#[test]
fn cap_index_advertises_read_only_idempotent_hint() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .unwrap()
        .to_path_buf();
    let worker = PcNativeWorker::new(repo_root);
    let idx = worker.registry().index_payload();
    let read_only = |id: u32| {
        idx.entries
            .iter()
            .find(|e| e.cap_id == id)
            .map(|e| e.tags.split(',').any(|t| t == "read-only"))
            .unwrap_or(false)
    };

    for id in [
        zep_bridge::CAP_PING,
        zep_bridge::CAP_PC_LIST,
        zep_bridge::CAP_PC_READ,
        zep_bridge::CAP_PC_GREP,
        zep_bridge::CAP_PC_SYS,
        zep_bridge::CAP_PC_JOB_STATUS,
        zep_bridge::CAP_PC_JOB_LOGS,
        zep_bridge::CAP_PC_PROJECTS,
    ] {
        assert!(read_only(id), "cap {id} must advertise read-only");
    }
    for id in [
        zep_bridge::CAP_PC_WRITE,
        zep_bridge::CAP_PC_EDIT,
        zep_bridge::CAP_PC_SHELL,
        zep_bridge::CAP_PC_JOB_START,
        zep_bridge::CAP_PC_JOB_INPUT,
        zep_bridge::CAP_PC_JOB_KILL,
    ] {
        assert!(!read_only(id), "cap {id} must not advertise read-only");
    }
}
