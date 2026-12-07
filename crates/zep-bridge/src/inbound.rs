#![forbid(unsafe_code)]

use crate::pc_worker::PcNativeWorker;
use serde_json::{json, Value};
use zep_core::DagRunner;
use zep_wire::{DagStep, ExecDagRequest};

/// Inbound MCP JSON-RPC 2.0 adapter exposing any native ZEP worker through just 3 progressive
/// discovery & batch tools (`zep_discover`, `zep_schema`, `zep_exec`) so Claude, ChatGPT, and
/// Gemini clients work immediately while eliminating >85% of tool-catalog token bloat.
pub struct McpInboundBridge {
    worker: PcNativeWorker,
    dag_runner: DagRunner,
}

impl McpInboundBridge {
    pub fn new(worker: PcNativeWorker) -> Self {
        Self {
            worker,
            dag_runner: DagRunner::default(),
        }
    }

    pub fn worker(&self) -> &PcNativeWorker {
        &self.worker
    }

    /// Returns the lean 3-tool MCP `tools/list` catalog.
    pub fn mcp_tools_catalog() -> Value {
        json!([
            {
                "name": "zep_discover",
                "description": "Search ZEP progressive capability index by keyword/tag. Returns compact cap_id, name, tags, and BLAKE3 schema pin.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Optional filter substring" }
                    }
                }
            },
            {
                "name": "zep_schema",
                "description": "Fetch full typed schema and BLAKE3 pin on-demand for a specific cap_id.",
                "inputSchema": {
                    "type": "object",
                    "required": ["cap_id"],
                    "properties": {
                        "cap_id": { "type": "integer" }
                    }
                }
            },
            {
                "name": "zep_exec",
                "description": "Execute a single ZEP capability or multi-step EXEC_DAG pipeline in 1 round-trip with mandatory BLAKE3 schema pinning.",
                "inputSchema": {
                    "type": "object",
                    "required": ["steps"],
                    "properties": {
                        "idempotency_key": { "type": "integer" },
                        "steps": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["cap_id", "schema_blake3", "arg"],
                                "properties": {
                                    "cap_id": { "type": "integer" },
                                    "schema_blake3": { "type": "string" },
                                    "arg": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            }
        ])
    }

    /// Processes one MCP JSON-RPC 2.0 request or notification.
    /// Returns `None` for JSON-RPC 2.0 notifications (requests without `"id"`, e.g.
    /// `notifications/initialized`) per the JSON-RPC 2.0 specification.
    pub fn handle_jsonrpc_opt(&mut self, req: &Value) -> Option<Value> {
        let Some(id) = req.get("id").cloned() else {
            // Notification: MUST NOT emit a response.
            return None;
        };
        Some(self.handle_jsonrpc_with_id(id, req))
    }

    /// Convenience wrapper for callers that only pass JSON-RPC requests with an `"id"`.
    pub fn handle_jsonrpc(&mut self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        self.handle_jsonrpc_with_id(id, req)
    }

    fn handle_jsonrpc_with_id(&mut self, id: Value, req: &Value) -> Value {
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "zep-bridge", "version": env!("CARGO_PKG_VERSION") }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": Self::mcp_tools_catalog() }
            }),
            "tools/call" => self.handle_tool_call(id, &params),
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        }
    }

    fn handle_tool_call(&mut self, id: Value, params: &Value) -> Value {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match name {
            "zep_discover" => {
                let q = args
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let idx = self.worker.registry().index_payload();
                let entries: Vec<Value> = idx
                    .entries
                    .into_iter()
                    .filter(|e| {
                        q.is_empty()
                            || e.name.to_ascii_lowercase().contains(&q)
                            || e.tags.to_ascii_lowercase().contains(&q)
                    })
                    .map(|e| {
                        json!({
                            "cap_id": e.cap_id,
                            "name": e.name,
                            "tags": e.tags,
                            "schema_blake3": hex_encode(&e.schema_blake3),
                        })
                    })
                    .collect();
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string(&entries).unwrap() }]
                    }
                })
            }
            "zep_schema" => {
                let Some(cap_id) = args
                    .get("cap_id")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                else {
                    return rpc_tool_error(id, "missing valid u32 cap_id");
                };
                match self.worker.registry().schema_response(cap_id) {
                    Ok(resp) => {
                        let out = json!({
                            "cap_id": resp.cap_id,
                            "schema_blake3": hex_encode(&resp.schema_blake3),
                            "schema": String::from_utf8_lossy(&resp.schema_bytes),
                        });
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": out.to_string() }]
                            }
                        })
                    }
                    Err(code) => rpc_tool_error(id, &format!("schema lookup failed: {code}")),
                }
            }
            "zep_exec" => {
                let idem = args
                    .get("idempotency_key")
                    .and_then(Value::as_u64)
                    .map(u128::from)
                    .unwrap_or(0);
                let Some(steps_arr) = args.get("steps").and_then(Value::as_array) else {
                    return rpc_tool_error(id, "missing steps array");
                };
                let mut steps = Vec::with_capacity(steps_arr.len());
                for s in steps_arr {
                    let Some(cap_id) = s
                        .get("cap_id")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                    else {
                        return rpc_tool_error(id, "step missing valid u32 cap_id");
                    };
                    let Some(hash_hex) = s.get("schema_blake3").and_then(Value::as_str) else {
                        return rpc_tool_error(id, "step missing schema_blake3");
                    };
                    let Some(schema_blake3) = hex_decode_32(hash_hex) else {
                        return rpc_tool_error(id, "invalid 64-char hex schema_blake3");
                    };
                    let Some(arg_str) = s.get("arg").and_then(Value::as_str) else {
                        return rpc_tool_error(id, "step arg must be a string");
                    };
                    steps.push(DagStep {
                        cap_id,
                        schema_blake3,
                        arg: arg_str.as_bytes().to_vec(),
                    });
                }

                let dag_req = ExecDagRequest {
                    idempotency_key: if idem == 0 {
                        // Distinct non-cached execution when caller omits idempotency_key
                        static NEXT: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(1);
                        u128::from(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                            | (1u128 << 127)
                    } else {
                        idem
                    },
                    steps,
                };

                let worker = &self.worker;
                match self
                    .dag_runner
                    .execute(&dag_req, worker.registry(), |cap_id, arg| {
                        worker.execute(cap_id, arg)
                    }) {
                    Ok(res) => {
                        let outputs = decode_dag_outputs(&res.body);
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string(&outputs).unwrap() }]
                            }
                        })
                    }
                    Err((code, msg)) => rpc_tool_error(id, &format!("{code}: {msg}")),
                }
            }
            _ => rpc_tool_error(id, &format!("unknown bridge tool: {name}")),
        }
    }
}

fn rpc_tool_error(id: Value, msg: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": true,
            "content": [{ "type": "text", "text": msg }]
        }
    })
}

fn decode_dag_outputs(body: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= body.len() {
        let len =
            u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > body.len() {
            break;
        }
        out.push(String::from_utf8_lossy(&body[pos..pos + len]).into_owned());
        pos += len;
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
