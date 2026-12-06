#![forbid(unsafe_code)]

//! Transport-agnostic Zero-MCP Native ZEP Agent Loop (`ZepAgentLoop`).
//!
//! Connects any [`LlmDriver`] (Gemini, Claude, OpenAI, Ollama, or deterministic [`MockLlmDriver`])
//! directly to a native ZEP worker ([`PcNativeWorker`]) with:
//! - Automatic Direct / Progressive capability projection (zero MCP)
//! - Mandatory `BLAKE3` schema-pin verification on every step
//! - Multi-step `EXEC_DAG` batching with `$PREV` piping and `idempotency_key` deduplication
//! - Cryptographic Ed25519 `APPROVAL_REQ` / `APPROVAL_RESP` gating for sensitive tools (`pc_shell`,
//!   `pc_write`, `pc_edit`, `pc_job_start`, `pc_job_kill`)

use crate::projection::{LlmProvider, ProjectionMode, ProviderProjection};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zep_bridge::{
    PcEditArgs, PcGrepArgs, PcJobInputArgs, PcJobKillArgs, PcJobLogsArgs, PcJobStartArgs,
    PcJobStatusArgs, PcListArgs, PcNativeWorker, PcProjectsArgs, PcReadArgs, PcShellArgs,
    PcSysArgs, PcWriteArgs, CAP_PC_EDIT, CAP_PC_GREP, CAP_PC_JOB_INPUT, CAP_PC_JOB_KILL,
    CAP_PC_JOB_LOGS, CAP_PC_JOB_START, CAP_PC_JOB_STATUS, CAP_PC_LIST, CAP_PC_PROJECTS,
    CAP_PC_READ, CAP_PC_SHELL, CAP_PC_SYS, CAP_PC_WRITE,
};
use zep_core::DagRunner;
use zep_net::{decode_hex32, hex_encode};
use zep_sec::verify_approval;
use zep_wire::{
    schema_hash, ApprovalReqPayload, ApprovalRespPayload, DagStep, ExecDagRequest,
    TypedResultPayload,
};

#[derive(Debug, Clone)]
pub struct LlmToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone)]
pub struct LlmTurnResponse {
    pub text: Option<String>,
    pub tool_calls: Vec<LlmToolCall>,
}

pub trait LlmDriver: Send {
    fn provider(&self) -> LlmProvider;

    fn complete<'a>(
        &'a mut self,
        system_prompt: &'a str,
        tools_json: &'a Value,
        messages: &'a [Value],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, String>> + Send + 'a>>;
}

/// Deterministic scripted driver for automated multi-provider end-to-end tests.
pub struct MockLlmDriver {
    provider: LlmProvider,
    turns: VecDeque<LlmTurnResponse>,
    pub observed_tools: Vec<Value>,
    pub observed_messages: Vec<Vec<Value>>,
}

impl MockLlmDriver {
    pub fn new(provider: LlmProvider, turns: Vec<LlmTurnResponse>) -> Self {
        Self {
            provider,
            turns: turns.into(),
            observed_tools: Vec::new(),
            observed_messages: Vec::new(),
        }
    }
}

impl LlmDriver for MockLlmDriver {
    fn provider(&self) -> LlmProvider {
        self.provider
    }

    fn complete<'a>(
        &'a mut self,
        _system_prompt: &'a str,
        tools_json: &'a Value,
        messages: &'a [Value],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, String>> + Send + 'a>> {
        self.observed_tools.push(tools_json.clone());
        self.observed_messages.push(messages.to_vec());
        let next = self
            .turns
            .pop_front()
            .ok_or_else(|| "mock exhausted".to_owned());
        Box::pin(async move { next })
    }
}

pub enum ApprovalDecision {
    Signed(ApprovalRespPayload),
    Denied(String),
}

pub type ApprovalHook = Box<dyn Fn(&ApprovalReqPayload) -> ApprovalDecision + Send + Sync>;

#[derive(Debug, Clone)]
pub struct TurnMetrics {
    pub final_text: String,
    pub llm_turns: usize,
    pub zep_calls: usize,
    pub projected_tools_bytes: usize,
    pub used_progressive_mode: bool,
}

const SENSITIVE_CAPS: &[u32] = &[
    CAP_PC_WRITE,
    CAP_PC_EDIT,
    CAP_PC_SHELL,
    CAP_PC_JOB_START,
    CAP_PC_JOB_KILL,
];

pub struct ZepAgentLoop<D: LlmDriver> {
    driver: D,
    worker: PcNativeWorker,
    dag_runner: DagRunner,
    mode: ProjectionMode,
    max_turns: usize,
    trusted_owner_pubkey: Option<[u8; 32]>,
    approval_hook: Option<ApprovalHook>,
    approval_seq: AtomicU64,
}

impl<D: LlmDriver> ZepAgentLoop<D> {
    pub fn new(driver: D, worker: PcNativeWorker, mode: ProjectionMode) -> Self {
        Self {
            driver,
            worker,
            dag_runner: DagRunner::default(),
            mode,
            max_turns: 10,
            trusted_owner_pubkey: None,
            approval_hook: None,
            approval_seq: AtomicU64::new(1),
        }
    }

    pub fn with_approval_gate(
        mut self,
        trusted_owner_pubkey: [u8; 32],
        hook: ApprovalHook,
    ) -> Self {
        self.trusted_owner_pubkey = Some(trusted_owner_pubkey);
        self.approval_hook = Some(hook);
        self
    }

    pub fn driver(&self) -> &D {
        &self.driver
    }

    pub fn worker(&self) -> &PcNativeWorker {
        &self.worker
    }

    pub async fn run_turn(&mut self, user_prompt: &str) -> Result<TurnMetrics, String> {
        let provider = self.driver.provider();
        let tools_json =
            ProviderProjection::build_tools(self.worker.registry(), provider, self.mode);
        let projected_tools_bytes = serde_json::to_string(&tools_json)
            .map(|s| s.len())
            .unwrap_or(0);
        let used_progressive_mode = ProviderProjection::uses_progressive(
            self.worker.registry().index_payload().entries.len(),
            self.mode,
        );

        let system_prompt = if used_progressive_mode {
            "You are connected directly to a native ZEP v4.0 worker (zero MCP). Use zep_search to discover capabilities and BLAKE3 pins, zep_inspect to read schemas, and zep_run_dag to execute 1 or more steps in one round-trip."
        } else {
            "You are connected directly to a native ZEP v4.0 worker (zero MCP). Call the projected ZEP capabilities directly."
        };

        let mut messages = vec![format_user_message(provider, user_prompt)];
        let mut zep_calls = 0usize;

        for llm_turns in 1..=self.max_turns {
            let resp = self
                .driver
                .complete(system_prompt, &tools_json, &messages)
                .await?;

            if resp.tool_calls.is_empty() {
                return Ok(TurnMetrics {
                    final_text: resp.text.unwrap_or_default(),
                    llm_turns,
                    zep_calls,
                    projected_tools_bytes,
                    used_progressive_mode,
                });
            }

            messages.push(format_assistant_tool_calls(provider, &resp));

            for call in &resp.tool_calls {
                zep_calls += 1;
                let typed = self.dispatch_tool_call(call);
                messages.push(ProviderProjection::format_tool_result(
                    provider, &call.id, &call.name, &typed,
                ));
            }
        }

        Err("agent loop exceeded max_turns".to_owned())
    }

    fn dispatch_tool_call(&mut self, call: &LlmToolCall) -> TypedResultPayload {
        match call.name.as_str() {
            "zep_search" => {
                let q = call
                    .arguments
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let entries: Vec<Value> = self
                    .worker
                    .registry()
                    .index_payload()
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
                TypedResultPayload::ok_text(serde_json::to_string(&entries).unwrap_or_default())
            }
            "zep_inspect" => {
                let Some(cap_id) = call
                    .arguments
                    .get("cap_id")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32)
                else {
                    return err_result("missing cap_id");
                };
                match self.worker.registry().schema_response(cap_id) {
                    Ok(resp) => TypedResultPayload::ok_text(
                        json!({
                            "cap_id": resp.cap_id,
                            "schema_blake3": hex_encode(&resp.schema_blake3),
                            "schema": String::from_utf8_lossy(&resp.schema_bytes),
                        })
                        .to_string(),
                    ),
                    Err(code) => err_result(format!("ZEP error: {code}")),
                }
            }
            "zep_run_dag" => self.dispatch_dag(&call.arguments),
            direct_name => self.dispatch_direct_capability(direct_name, &call.arguments),
        }
    }

    fn dispatch_dag(&mut self, args: &Value) -> TypedResultPayload {
        let Some(steps_arr) = args.get("steps").and_then(Value::as_array) else {
            return err_result("missing steps array");
        };
        let idem = args
            .get("idempotency_key")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u128;

        let mut steps = Vec::with_capacity(steps_arr.len());
        for s in steps_arr {
            let Some(cap_id) = s.get("cap_id").and_then(Value::as_u64).map(|v| v as u32) else {
                return err_result("step missing cap_id");
            };
            let Some(pin_hex) = s.get("schema_blake3").and_then(Value::as_str) else {
                return err_result("step missing schema_blake3");
            };
            let pin = match decode_hex32(pin_hex) {
                Ok(h) => h,
                Err(e) => return err_result(format!("bad schema_blake3: {e}")),
            };
            let arg_val = s.get("arg").cloned().unwrap_or(Value::Null);
            let encoded_arg = match encode_cap_arg(cap_id, &arg_val) {
                Ok(b) => b,
                Err(e) => return err_result(e),
            };
            if let Err(e) = self.enforce_approval_if_needed(cap_id, &encoded_arg) {
                return err_result(e);
            }
            steps.push(DagStep {
                cap_id,
                schema_blake3: pin,
                arg: encoded_arg,
            });
        }

        // Single-step fast path preserves exact multimodal MediaType (e.g. PNG/PDF)
        if steps.len() == 1 {
            let step = &steps[0];
            if let Err(code) = self
                .worker
                .registry()
                .verify_pin(step.cap_id, &step.schema_blake3)
            {
                return err_result(format!("ZEP error: {code}"));
            }
            return match self.worker.execute_typed(step.cap_id, &step.arg) {
                Ok(typed) => typed,
                Err(e) => err_result(e),
            };
        }

        let dag = ExecDagRequest {
            idempotency_key: idem,
            steps,
        };
        let worker = &self.worker;
        match self
            .dag_runner
            .execute(&dag, worker.registry(), |cid, arg| worker.execute(cid, arg))
        {
            Ok(res) => TypedResultPayload {
                status: res.status,
                parts: vec![zep_wire::ContentPart::text(
                    String::from_utf8_lossy(&res.body).into_owned(),
                )],
            },
            Err((code, msg)) => err_result(format!("ZEP error {code}: {msg}")),
        }
    }

    fn dispatch_direct_capability(&mut self, name: &str, args: &Value) -> TypedResultPayload {
        let entry = self
            .worker
            .registry()
            .index_payload()
            .entries
            .into_iter()
            .find(|e| e.name == name);
        let Some(e) = entry else {
            return err_result(format!("unknown ZEP capability '{name}'"));
        };
        let encoded_arg = match encode_cap_arg(e.cap_id, args) {
            Ok(b) => b,
            Err(err) => return err_result(err),
        };
        if let Err(err) = self.enforce_approval_if_needed(e.cap_id, &encoded_arg) {
            return err_result(err);
        }
        if let Err(code) = self
            .worker
            .registry()
            .verify_pin(e.cap_id, &e.schema_blake3)
        {
            return err_result(format!("ZEP error: {code}"));
        }
        match self.worker.execute_typed(e.cap_id, &encoded_arg) {
            Ok(typed) => typed,
            Err(err) => err_result(err),
        }
    }

    fn enforce_approval_if_needed(&self, cap_id: u32, encoded_arg: &[u8]) -> Result<(), String> {
        if !SENSITIVE_CAPS.contains(&cap_id) {
            return Ok(());
        }
        let (Some(owner_pub), Some(hook)) = (
            self.trusted_owner_pubkey.as_ref(),
            self.approval_hook.as_ref(),
        ) else {
            return Ok(());
        };
        let req = ApprovalReqPayload {
            approval_id: self.approval_seq.fetch_add(1, Ordering::Relaxed),
            cap_id,
            args_blake3: schema_hash(encoded_arg),
            summary: format!("Approve sensitive ZEP capability cap_id={cap_id}"),
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        match hook(&req) {
            ApprovalDecision::Signed(resp) => match verify_approval(&resp, &req, owner_pub, now) {
                Ok(true) => Ok(()),
                Ok(false) => Err("ApprovalDenied(20): owner explicitly denied action".into()),
                Err(e) => Err(format!(
                    "ApprovalDenied(20): cryptographic verification failed ({e})"
                )),
            },
            ApprovalDecision::Denied(reason) => Err(format!("ApprovalDenied(20): {reason}")),
        }
    }
}

fn err_result(msg: impl Into<String>) -> TypedResultPayload {
    TypedResultPayload {
        status: 1,
        parts: vec![zep_wire::ContentPart::text(msg.into())],
    }
}

fn s_field(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_owned()
}

fn encode_cap_arg(cap_id: u32, arg: &Value) -> Result<Vec<u8>, String> {
    if let Some(raw_s) = arg.as_str() {
        // String shorthand for legacy caps 1..=5 or JSON-encoded rich args for caps 6..=14
        if cap_id <= 5 {
            return Ok(raw_s.as_bytes().to_vec());
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(raw_s) {
            return encode_cap_arg(cap_id, &parsed);
        }
    }
    match cap_id {
        1 => Ok(Vec::new()),
        CAP_PC_LIST => Ok(PcListArgs {
            path: s_field(arg, "path"),
            cwd: s_field(arg, "cwd"),
        }
        .encode()),
        CAP_PC_READ => Ok(PcReadArgs {
            path: s_field(arg, "path"),
            cwd: s_field(arg, "cwd"),
            limit: arg.get("limit").and_then(Value::as_u64),
            offset: arg.get("offset").and_then(Value::as_u64),
            page: arg.get("page").and_then(Value::as_u64),
            as_image: arg
                .get("as_image")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
        .encode()),
        CAP_PC_GREP => Ok(PcGrepArgs {
            pattern: s_field(arg, "pattern"),
            path: s_field(arg, "path"),
            glob: s_field(arg, "glob"),
        }
        .encode()),
        CAP_PC_SYS => Ok(PcSysArgs {
            what: s_field(arg, "what"),
            cwd: s_field(arg, "cwd"),
        }
        .encode()),
        CAP_PC_WRITE => Ok(PcWriteArgs {
            path: s_field(arg, "path"),
            content: s_field(arg, "content"),
            cwd: s_field(arg, "cwd"),
        }
        .encode()),
        CAP_PC_EDIT => Ok(PcEditArgs {
            path: s_field(arg, "path"),
            old_text: s_field(arg, "old_text"),
            new_text: s_field(arg, "new_text"),
            replace_all: arg
                .get("replace_all")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            cwd: s_field(arg, "cwd"),
        }
        .encode()),
        CAP_PC_SHELL => Ok(PcShellArgs {
            command: s_field(arg, "command"),
            cwd: s_field(arg, "cwd"),
            timeout_ms: arg.get("timeout_ms").and_then(Value::as_u64),
        }
        .encode()),
        CAP_PC_JOB_START => Ok(PcJobStartArgs {
            command: s_field(arg, "command"),
            cwd: s_field(arg, "cwd"),
            timeout_sec: arg.get("timeout_sec").and_then(Value::as_u64),
        }
        .encode()),
        CAP_PC_JOB_STATUS => Ok(PcJobStatusArgs {
            id: s_field(arg, "id"),
        }
        .encode()),
        CAP_PC_JOB_LOGS => Ok(PcJobLogsArgs {
            id: s_field(arg, "id"),
            tail_bytes: arg.get("tail_bytes").and_then(Value::as_u64),
            offset: arg.get("offset").and_then(Value::as_u64),
        }
        .encode()),
        CAP_PC_JOB_INPUT => Ok(PcJobInputArgs {
            id: s_field(arg, "id"),
            input: s_field(arg, "input"),
            close_stdin: arg
                .get("close_stdin")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
        .encode()),
        CAP_PC_JOB_KILL => Ok(PcJobKillArgs {
            id: s_field(arg, "id"),
        }
        .encode()),
        CAP_PC_PROJECTS => Ok(PcProjectsArgs {
            cwd: s_field(arg, "cwd"),
        }
        .encode()),
        _ => Err(format!("unsupported cap_id {cap_id}")),
    }
}

fn format_user_message(provider: LlmProvider, text: &str) -> Value {
    match provider {
        LlmProvider::Gemini => json!({ "role": "user", "parts": [{ "text": text }] }),
        LlmProvider::Anthropic | LlmProvider::OpenAi => json!({ "role": "user", "content": text }),
    }
}

fn format_assistant_tool_calls(provider: LlmProvider, resp: &LlmTurnResponse) -> Value {
    match provider {
        LlmProvider::Gemini => {
            let mut parts = Vec::new();
            if let Some(t) = &resp.text {
                parts.push(json!({ "text": t }));
            }
            for c in &resp.tool_calls {
                parts.push(json!({
                    "functionCall": { "name": c.name, "args": c.arguments }
                }));
            }
            json!({ "role": "model", "parts": parts })
        }
        LlmProvider::Anthropic => {
            let mut blocks = Vec::new();
            if let Some(t) = &resp.text {
                blocks.push(json!({ "type": "text", "text": t }));
            }
            for c in &resp.tool_calls {
                blocks.push(json!({
                    "type": "tool_use",
                    "id": c.id,
                    "name": c.name,
                    "input": c.arguments
                }));
            }
            json!({ "role": "assistant", "content": blocks })
        }
        LlmProvider::OpenAi => {
            let calls: Vec<Value> = resp
                .tool_calls
                .iter()
                .map(|c| {
                    json!({
                        "id": c.id,
                        "type": "function",
                        "function": {
                            "name": c.name,
                            "arguments": serde_json::to_string(&c.arguments).unwrap_or_else(|_| "{}".into())
                        }
                    })
                })
                .collect();
            json!({
                "role": "assistant",
                "content": resp.text,
                "tool_calls": calls
            })
        }
    }
}
