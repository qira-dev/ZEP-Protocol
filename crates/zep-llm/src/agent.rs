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
use zep_core::{CapRegistry, DagRunner};
use zep_net::{decode_hex32, hex_encode, ZepClient};
use zep_sec::{random_u64, verify_approval};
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
    CAP_PC_JOB_INPUT,
    CAP_PC_JOB_KILL,
];

pub struct ZepAgentLoop<D: LlmDriver> {
    driver: D,
    worker: PcNativeWorker,
    remote_client: Option<ZepClient>,
    remote_registry: Option<CapRegistry>,
    dag_runner: DagRunner,
    mode: ProjectionMode,
    max_turns: usize,
    trusted_owner_pubkey: Option<[u8; 32]>,
    approval_hook: Option<ApprovalHook>,
    allow_unapproved_sensitive: bool,
    approval_seq: AtomicU64,
}

impl<D: LlmDriver> ZepAgentLoop<D> {
    pub fn new(driver: D, worker: PcNativeWorker, mode: ProjectionMode) -> Self {
        Self {
            driver,
            worker,
            remote_client: None,
            remote_registry: None,
            dag_runner: DagRunner::default(),
            mode,
            max_turns: 10,
            trusted_owner_pubkey: None,
            approval_hook: None,
            allow_unapproved_sensitive: false,
            approval_seq: AtomicU64::new(1),
        }
    }

    /// Routes capability discovery and execution over an authenticated remote [`ZepClient`]
    /// (`zep+quic://`, `zep+wss://`, or Linux `zep+shm://`) instead of the local in-process worker.
    /// Fetches the token-scoped `CAP_INDEX` and `CAP_SCHEMA` payloads over `Noise_IK` E2EE and
    /// verifies every schema's `BLAKE3` pin before projecting tools to the LLM.
    pub async fn with_remote_client(mut self, mut client: ZepClient) -> Result<Self, String> {
        let idx = client
            .cap_index()
            .await
            .map_err(|e| format!("remote CAP_INDEX failed: {e}"))?;
        let mut reg = CapRegistry::new();
        for entry in idx.entries {
            let schema_resp = client
                .cap_schema(entry.cap_id)
                .await
                .map_err(|e| format!("remote CAP_SCHEMA({}) failed: {e}", entry.cap_id))?;
            if schema_hash(&schema_resp.schema_bytes) != entry.schema_blake3
                || schema_resp.schema_blake3 != entry.schema_blake3
            {
                return Err(format!(
                    "remote schema pin mismatch for cap_id={} ({})",
                    entry.cap_id, entry.name
                ));
            }
            reg.register(
                entry.cap_id,
                entry.name,
                entry.tags,
                schema_resp.schema_bytes,
            );
        }
        self.remote_client = Some(client);
        self.remote_registry = Some(reg);
        Ok(self)
    }

    fn active_registry(&self) -> &CapRegistry {
        self.remote_registry
            .as_ref()
            .unwrap_or_else(|| self.worker.registry())
    }

    /// Explicitly opts into running sensitive capabilities (`pc_write`, `pc_edit`, `pc_shell`,
    /// `pc_job_*`) without an Ed25519 approval gate. Defaults to **fail-closed (`false`)**.
    pub fn allow_unapproved_sensitive_tools(mut self) -> Self {
        self.allow_unapproved_sensitive = true;
        self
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
            ProviderProjection::build_tools(self.active_registry(), provider, self.mode);
        let projected_tools_bytes = serde_json::to_string(&tools_json)
            .map(|s| s.len())
            .unwrap_or(0);
        let used_progressive_mode = ProviderProjection::uses_progressive(
            self.active_registry().index_payload().entries.len(),
            self.mode,
        );

        let system_prompt = if used_progressive_mode {
            "You are connected directly to a native ZEP v7.0.1 worker (zero MCP). Use zep_search to discover capabilities and BLAKE3 pins, zep_inspect to read schemas, and zep_run_dag to execute 1 or more steps in one round-trip."
        } else {
            "You are connected directly to a native ZEP v7.0.1 worker (zero MCP). Call the projected ZEP capabilities directly."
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

            // Execute every tool call in the assistant turn and batch all results into provider-
            // compliant message(s) (1 user turn for Anthropic/Gemini; N tool msgs + optional
            // follow-up user image turn for OpenAI).
            let mut results_owned: Vec<(String, String, TypedResultPayload)> =
                Vec::with_capacity(resp.tool_calls.len());
            for call in &resp.tool_calls {
                zep_calls += 1;
                let typed = self.dispatch_tool_call(call).await;
                results_owned.push((call.id.clone(), call.name.clone(), typed));
            }
            let refs: Vec<(&str, &str, &TypedResultPayload)> = results_owned
                .iter()
                .map(|(id, name, res)| (id.as_str(), name.as_str(), res))
                .collect();
            messages.extend(ProviderProjection::format_tool_results(provider, &refs));
        }

        Err("agent loop exceeded max_turns".to_owned())
    }

    async fn dispatch_tool_call(&mut self, call: &LlmToolCall) -> TypedResultPayload {
        match call.name.as_str() {
            "zep_search" => {
                let q = call
                    .arguments
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let entries: Vec<Value> = self
                    .active_registry()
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
                    .and_then(|v| u32::try_from(v).ok())
                else {
                    return err_result("missing valid u32 cap_id");
                };
                match self.active_registry().schema_response(cap_id) {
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
            "zep_run_dag" => self.dispatch_dag(&call.arguments).await,
            direct_name => {
                self.dispatch_direct_capability(direct_name, &call.arguments)
                    .await
            }
        }
    }

    async fn dispatch_dag(&mut self, args: &Value) -> TypedResultPayload {
        let Some(steps_arr) = args.get("steps").and_then(Value::as_array) else {
            return err_result("missing steps array");
        };
        if steps_arr.is_empty() || steps_arr.len() > zep_core::MAX_DAG_STEPS {
            return err_result(format!("dag step count {} out of bounds", steps_arr.len()));
        }
        let idem = args
            .get("idempotency_key")
            .and_then(Value::as_u64)
            .map(u128::from)
            .unwrap_or(0);

        struct ParsedStep {
            cap_id: u32,
            pin: [u8; 32],
            arg_val: Value,
        }

        let mut parsed_steps = Vec::with_capacity(steps_arr.len());
        for s in steps_arr {
            let Some(cap_id) = s
                .get("cap_id")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
            else {
                return err_result("step missing valid u32 cap_id");
            };
            let Some(pin_hex) = s.get("schema_blake3").and_then(Value::as_str) else {
                return err_result("step missing schema_blake3");
            };
            let pin = match decode_hex32(pin_hex) {
                Ok(h) => h,
                Err(e) => return err_result(format!("bad schema_blake3: {e}")),
            };
            if let Err(code) = self.active_registry().verify_pin(cap_id, &pin) {
                return err_result(format!("ZEP error: {code}"));
            }
            let arg_val = s.get("arg").cloned().unwrap_or(Value::Null);
            parsed_steps.push(ParsedStep {
                cap_id,
                pin,
                arg_val,
            });
        }

        // Single-step fast path preserves exact multimodal MediaType (e.g. PNG/PDF)
        if parsed_steps.len() == 1 {
            let step = &parsed_steps[0];
            let encoded_arg = match encode_cap_arg(step.cap_id, &step.arg_val) {
                Ok(b) => b,
                Err(e) => return err_result(e),
            };
            let summary = summarize_cap_call(step.cap_id, &step.arg_val);
            if let Err(e) = self.enforce_approval_if_needed(step.cap_id, &encoded_arg, &summary) {
                return err_result(e);
            }
            return self
                .execute_single_cap(step.cap_id, step.pin, encoded_arg, idem)
                .await;
        }

        // Check whether any step references `$PREV` inside structured JSON args (caps 6..=14).
        let has_structured_prev = parsed_steps
            .iter()
            .skip(1)
            .any(|s| s.cap_id > 5 && json_contains_prev(&s.arg_val));

        if has_structured_prev {
            // Execute sequentially with value-level `$PREV` / `$STEP[i]` substitution BEFORE rkyv
            // encoding and evaluate the approval gate on the POST-expanded encoded bytes!
            let mut combined = Vec::new();
            let mut prev_out = Vec::new();
            let mut completed_texts: Vec<String> = Vec::new();
            let max_out = zep_core::DEFAULT_MAX_DAG_OUTPUT_BYTES;
            for (idx, step) in parsed_steps.iter().enumerate() {
                let prev_text = String::from_utf8_lossy(&prev_out);
                let resolved_val = match substitute_refs_json(
                    &step.arg_val,
                    &prev_text,
                    &completed_texts,
                    max_out,
                ) {
                    Ok(v) => v,
                    Err(e) => return err_result(format!("step {idx}: {e}")),
                };
                let encoded_arg = match encode_cap_arg(step.cap_id, &resolved_val) {
                    Ok(b) => b,
                    Err(e) => return err_result(e),
                };
                let summary = summarize_cap_call(step.cap_id, &resolved_val);
                if let Err(e) = self.enforce_approval_if_needed(step.cap_id, &encoded_arg, &summary)
                {
                    return err_result(e);
                }
                let out = match self
                    .execute_raw_cap(step.cap_id, step.pin, encoded_arg, 0)
                    .await
                {
                    Ok(o) => o,
                    Err(e) => return err_result(format!("step {idx} failed: {e}")),
                };
                if combined.len().saturating_add(4 + out.len()) > max_out {
                    return err_result(format!("dag output exceeded {max_out} bytes"));
                }
                combined.extend_from_slice(&(out.len() as u32).to_le_bytes());
                combined.extend_from_slice(&out);
                completed_texts.push(String::from_utf8_lossy(&out).into_owned());
                prev_out = out;
            }
            return TypedResultPayload {
                status: 0,
                parts: vec![zep_wire::ContentPart::text(
                    String::from_utf8_lossy(&combined).into_owned(),
                )],
            };
        }

        // Standard multi-step DAG path using DagRunner::execute_with_gate so approvals are
        // ALWAYS evaluated on post-`$PREV`-expanded bytes (closes `$PREV` TOCTOU!).
        let mut steps = Vec::with_capacity(parsed_steps.len());
        let mut summaries = Vec::with_capacity(parsed_steps.len());
        for s in &parsed_steps {
            let encoded_arg = match encode_cap_arg(s.cap_id, &s.arg_val) {
                Ok(b) => b,
                Err(e) => return err_result(e),
            };
            summaries.push(summarize_cap_call(s.cap_id, &s.arg_val));
            steps.push(DagStep {
                cap_id: s.cap_id,
                schema_blake3: s.pin,
                arg: encoded_arg,
            });
        }

        if self.remote_client.is_some() {
            // Check local approval gates on each static step before dispatching remote EXEC_DAG;
            // if an approval hook is installed, also wire it into `exec_dag_with_approval` so
            // server-side post-`$PREV`/`$STEP[i]` ApprovalReq frames are signed & verified live!
            for (idx, step) in steps.iter().enumerate() {
                if let Err(e) = self.enforce_approval_if_needed(
                    step.cap_id,
                    &step.arg,
                    summaries
                        .get(idx)
                        .map(String::as_str)
                        .unwrap_or("Approve remote DAG step"),
                ) {
                    return err_result(e);
                }
            }
            if let Some(cli) = self.remote_client.as_mut() {
                let remote_res = if let Some(h) = self.approval_hook.as_ref() {
                    cli.exec_dag_with_approval(steps, idem, |areq, _hs_hash| match h(areq) {
                        ApprovalDecision::Signed(resp) => Some(resp),
                        ApprovalDecision::Denied(_) => None,
                    })
                    .await
                } else {
                    cli.exec_dag(steps, idem).await
                };
                return match remote_res {
                    Ok(res) => TypedResultPayload {
                        status: res.status,
                        parts: vec![zep_wire::ContentPart::text(
                            String::from_utf8_lossy(&res.body).into_owned(),
                        )],
                    },
                    Err(e) => err_result(format!("remote ZEP EXEC_DAG error: {e}")),
                };
            }
        }

        let dag = ExecDagRequest {
            idempotency_key: idem,
            steps,
        };
        let worker = &self.worker;
        let trusted_owner_pubkey = self.trusted_owner_pubkey;
        let approval_hook = self.approval_hook.as_ref();
        let allow_unapproved = self.allow_unapproved_sensitive;
        let approval_seq = &self.approval_seq;
        match self.dag_runner.execute_with_gate(
            &dag,
            worker.registry(),
            |idx, cid, resolved_arg| {
                let sum = summaries
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| format!("Approve sensitive ZEP cap_id={cid}"));
                check_approval_gate(
                    cid,
                    resolved_arg,
                    &sum,
                    trusted_owner_pubkey.as_ref(),
                    approval_hook,
                    allow_unapproved,
                    approval_seq,
                )
                .map_err(|msg| (zep_wire::ErrorCode::ApprovalDenied, msg))
            },
            |cid, arg| worker.execute(cid, arg),
        ) {
            Ok(res) => TypedResultPayload {
                status: res.status,
                parts: vec![zep_wire::ContentPart::text(
                    String::from_utf8_lossy(&res.body).into_owned(),
                )],
            },
            Err((code, msg)) => err_result(format!("ZEP error {code}: {msg}")),
        }
    }

    async fn dispatch_direct_capability(&mut self, name: &str, args: &Value) -> TypedResultPayload {
        let entry = self
            .active_registry()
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
        let summary = summarize_cap_call(e.cap_id, args);
        if let Err(err) = self.enforce_approval_if_needed(e.cap_id, &encoded_arg, &summary) {
            return err_result(err);
        }
        if let Err(code) = self
            .active_registry()
            .verify_pin(e.cap_id, &e.schema_blake3)
        {
            return err_result(format!("ZEP error: {code}"));
        }
        self.execute_single_cap(e.cap_id, e.schema_blake3, encoded_arg, 0)
            .await
    }

    async fn execute_single_cap(
        &mut self,
        cap_id: u32,
        pin: [u8; 32],
        encoded_arg: Vec<u8>,
        idem: u128,
    ) -> TypedResultPayload {
        if let Some(cli) = self.remote_client.as_mut() {
            return match cli.exec(cap_id, pin, encoded_arg, idem).await {
                Ok(res) => remote_body_to_typed(res.status, res.body),
                Err(e) => err_result(format!("remote ZEP EXEC error: {e}")),
            };
        }
        match self.worker.execute_typed(cap_id, &encoded_arg) {
            Ok(typed) => typed,
            Err(err) => err_result(err),
        }
    }

    async fn execute_raw_cap(
        &mut self,
        cap_id: u32,
        pin: [u8; 32],
        encoded_arg: Vec<u8>,
        idem: u128,
    ) -> Result<Vec<u8>, String> {
        if let Some(cli) = self.remote_client.as_mut() {
            return cli
                .exec(cap_id, pin, encoded_arg, idem)
                .await
                .map(|r| r.body)
                .map_err(|e| e.to_string());
        }
        self.worker.execute(cap_id, &encoded_arg)
    }

    fn enforce_approval_if_needed(
        &self,
        cap_id: u32,
        encoded_arg: &[u8],
        summary: &str,
    ) -> Result<(), String> {
        check_approval_gate(
            cap_id,
            encoded_arg,
            summary,
            self.trusted_owner_pubkey.as_ref(),
            self.approval_hook.as_ref(),
            self.allow_unapproved_sensitive,
            &self.approval_seq,
        )
    }
}

fn check_approval_gate(
    cap_id: u32,
    encoded_arg: &[u8],
    summary: &str,
    trusted_owner_pubkey: Option<&[u8; 32]>,
    approval_hook: Option<&ApprovalHook>,
    allow_unapproved_sensitive: bool,
    approval_seq: &AtomicU64,
) -> Result<(), String> {
    if !SENSITIVE_CAPS.contains(&cap_id) {
        return Ok(());
    }
    let (Some(owner_pub), Some(hook)) = (trusted_owner_pubkey, approval_hook) else {
        if allow_unapproved_sensitive {
            return Ok(());
        }
        return Err(format!(
            "ApprovalDenied(20): sensitive capability cap_id={cap_id} blocked (fail-closed: no approval gate configured)"
        ));
    };
    let _ = approval_seq.fetch_add(1, Ordering::Relaxed);
    let req = ApprovalReqPayload {
        approval_id: random_u64(),
        cap_id,
        args_blake3: schema_hash(encoded_arg),
        summary: summary.to_owned(),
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

fn summarize_cap_call(cap_id: u32, arg: &Value) -> String {
    let preview = serde_json::to_string(arg).unwrap_or_default();
    let mut end = preview.len().min(160);
    while end > 0 && !preview.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "Approve sensitive ZEP cap_id={cap_id} args={}",
        &preview[..end]
    )
}

fn json_contains_prev(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains("$PREV") || s.contains("$STEP["),
        Value::Array(a) => a.iter().any(json_contains_prev),
        Value::Object(m) => m.values().any(json_contains_prev),
        _ => false,
    }
}

fn substitute_refs_json(
    v: &Value,
    prev: &str,
    completed: &[String],
    max_bytes: usize,
) -> Result<Value, String> {
    match v {
        Value::String(s) => {
            if !s.contains("$PREV") && !s.contains("$STEP[") {
                return Ok(Value::String(s.clone()));
            }
            let mut out = String::with_capacity(s.len().min(max_bytes));
            let bytes = s.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if s[i..].starts_with("$PREV") {
                    if out.len().saturating_add(prev.len()) > max_bytes {
                        return Err(format!("$PREV expansion exceeds {max_bytes} bytes"));
                    }
                    out.push_str(prev);
                    i += 5;
                } else if s[i..].starts_with("$STEP[") {
                    let rest = &s[i + 6..];
                    let Some(close) = rest.find(']') else {
                        return Err("unterminated $STEP[i] reference".to_owned());
                    };
                    let idx: usize = rest[..close]
                        .parse()
                        .map_err(|_| format!("invalid $STEP[{}] index", &rest[..close]))?;
                    let step_out = completed
                        .get(idx)
                        .ok_or_else(|| format!("$STEP[{idx}] references uncompleted step"))?;
                    if out.len().saturating_add(step_out.len()) > max_bytes {
                        return Err(format!("$STEP[{idx}] expansion exceeds {max_bytes} bytes"));
                    }
                    out.push_str(step_out);
                    i += 6 + close + 1;
                } else {
                    let ch = s[i..].chars().next().unwrap();
                    if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                        return Err(format!("DAG expansion exceeds {max_bytes} bytes"));
                    }
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            Ok(Value::String(out))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(substitute_refs_json(item, prev, completed, max_bytes)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, val) in map {
                out.insert(
                    k.clone(),
                    substitute_refs_json(val, prev, completed, max_bytes)?,
                );
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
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

fn remote_body_to_typed(status: u32, body: Vec<u8>) -> TypedResultPayload {
    let media_type = if body.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        zep_wire::MediaType::ImagePng
    } else if body.starts_with(&[0xFF, 0xD8, 0xFF]) {
        zep_wire::MediaType::ImageJpeg
    } else if body.len() >= 12 && &body[0..4] == b"RIFF" && &body[8..12] == b"WEBP" {
        zep_wire::MediaType::ImageWebp
    } else if body.starts_with(b"%PDF-") {
        zep_wire::MediaType::Pdf
    } else if body.len() >= 12 && &body[0..4] == b"RIFF" && &body[8..12] == b"WAVE" {
        zep_wire::MediaType::AudioWav
    } else if std::str::from_utf8(&body).is_ok() {
        zep_wire::MediaType::Utf8Text
    } else {
        zep_wire::MediaType::OctetStream
    };
    TypedResultPayload {
        status,
        parts: vec![zep_wire::ContentPart::binary(media_type, body)],
    }
}
