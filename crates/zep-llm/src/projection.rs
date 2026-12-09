#![forbid(unsafe_code)]

//! Provider-native tool & multimodal result projection for Gemini, Anthropic Claude, and
//! OpenAI / Ollama / vLLM APIs — zero MCP, zero UTCP.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use zep_core::CapRegistry;
use zep_net::hex_encode;
use zep_wire::{MediaType, TypedResultPayload};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmProvider {
    Gemini,
    Anthropic,
    OpenAi,
}

impl LlmProvider {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "gemini" | "google" => Some(Self::Gemini),
            "anthropic" | "claude" => Some(Self::Anthropic),
            "openai" | "gpt" | "ollama" | "vllm" | "local" => Some(Self::OpenAi),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionMode {
    /// Projects capabilities directly when `count <= direct_threshold`, otherwise switches to
    /// 3-tool progressive ZEP discovery + DAG batching to save >85% context tokens.
    Auto { direct_threshold: usize },
    /// Always project every capability schema directly into the LLM tool list.
    Direct,
    /// Always project the 3-tool progressive ZEP interface (`zep_search`, `zep_inspect`, `zep_run_dag`).
    Progressive,
}

impl Default for ProjectionMode {
    fn default() -> Self {
        Self::Auto {
            direct_threshold: 8,
        }
    }
}

/// Stateless compiler from ZEP `CapRegistry` / `TypedResultPayload` to provider-native JSON.
pub struct ProviderProjection;

impl ProviderProjection {
    pub fn uses_progressive(cap_count: usize, mode: ProjectionMode) -> bool {
        match mode {
            ProjectionMode::Auto { direct_threshold } => cap_count > direct_threshold,
            ProjectionMode::Direct => false,
            ProjectionMode::Progressive => true,
        }
    }

    /// Builds canonical provider-native tool definitions directly from a ZEP `CapRegistry`.
    pub fn build_tools(
        registry: &CapRegistry,
        provider: LlmProvider,
        mode: ProjectionMode,
    ) -> Value {
        let idx = registry.index_payload();
        let progressive = Self::uses_progressive(idx.entries.len(), mode);
        let specs: Vec<(String, String, Value)> = if progressive {
            Self::progressive_tool_specs(idx.entries.len())
        } else {
            idx.entries
                .iter()
                .map(|e| {
                    let schema: Value = registry
                        .schema_response(e.cap_id)
                        .ok()
                        .and_then(|r| serde_json::from_slice(&r.schema_bytes).ok())
                        .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
                    let pin_short = &hex_encode(&e.schema_blake3)[..12];
                    let desc = format!(
                        "ZEP cap_id={} tags=[{}] pin={}",
                        e.cap_id, e.tags, pin_short
                    );
                    (e.name.clone(), desc, schema)
                })
                .collect()
        };

        match provider {
            LlmProvider::Gemini => {
                let decls: Vec<Value> = specs
                    .into_iter()
                    .map(|(name, description, parameters)| {
                        json!({
                            "name": name,
                            "description": description,
                            "parameters": normalize_gemini_schema(&parameters)
                        })
                    })
                    .collect();
                json!([{ "functionDeclarations": decls }])
            }
            LlmProvider::Anthropic => {
                let tools: Vec<Value> = specs
                    .into_iter()
                    .map(|(name, description, input_schema)| {
                        json!({
                            "name": name,
                            "description": description,
                            "input_schema": input_schema
                        })
                    })
                    .collect();
                Value::Array(tools)
            }
            LlmProvider::OpenAi => {
                let tools: Vec<Value> = specs
                    .into_iter()
                    .map(|(name, description, parameters)| {
                        json!({
                            "type": "function",
                            "function": {
                                "name": name,
                                "description": description,
                                "parameters": parameters
                            }
                        })
                    })
                    .collect();
                Value::Array(tools)
            }
        }
    }

    fn progressive_tool_specs(total_caps: usize) -> Vec<(String, String, Value)> {
        vec![
            (
                "zep_search".into(),
                format!("Search {total_caps} ZEP capabilities by keyword/tag; returns cap_id + BLAKE3 pin."),
                json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Optional filter keyword" }
                    }
                }),
            ),
            (
                "zep_inspect".into(),
                "Fetch full typed schema and BLAKE3 digest for one cap_id on demand.".into(),
                json!({
                    "type": "object",
                    "required": ["cap_id"],
                    "properties": {
                        "cap_id": { "type": "integer" }
                    }
                }),
            ),
            (
                "zep_run_dag".into(),
                "Execute 1..64 ZEP steps in a single round-trip with mandatory BLAKE3 schema pins and $PREV piping.".into(),
                json!({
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
                }),
            ),
        ]
    }

    /// Formats one or more tool results from a single assistant turn into provider-compliant
    /// message(s):
    /// - **Anthropic**: batches ALL `tool_result` blocks into ONE `role: "user"` message, and
    ///   whitelists `image` (`png`/`jpeg`/`webp`) and `document` (`application/pdf`).
    /// - **Gemini**: batches ALL `functionResponse` + `inlineData` parts into ONE `role: "user"` turn.
    /// - **OpenAI**: emits ONE `role: "tool"` message per call with string `content` (no `"name"`,
    ///   no `image_url` inside `role: "tool"`), followed by ONE `role: "user"` message carrying
    ///   any multimodal `image_url` blocks.
    pub fn format_tool_results(
        provider: LlmProvider,
        results: &[(&str, &str, &TypedResultPayload)],
    ) -> Vec<Value> {
        match provider {
            LlmProvider::Gemini => {
                let mut parts = Vec::new();
                for &(call_id, tool_name, result) in results {
                    let (combined_text, binary_parts) = split_typed_parts(result);
                    let _ = call_id;
                    parts.push(json!({
                        "functionResponse": {
                            "name": tool_name,
                            "response": {
                                "status": result.status,
                                "output": combined_text,
                                "attachments": binary_parts.len()
                            }
                        }
                    }));
                    for (mt, bytes) in binary_parts {
                        parts.push(json!({
                            "inlineData": {
                                "mimeType": mt.mime_str(),
                                "data": B64.encode(bytes)
                            }
                        }));
                    }
                }
                vec![json!({ "role": "user", "parts": parts })]
            }
            LlmProvider::Anthropic => {
                let mut blocks = Vec::new();
                for &(call_id, _tool_name, result) in results {
                    let (combined_text, binary_parts) = split_typed_parts(result);
                    let mut content = Vec::new();
                    if !combined_text.is_empty() || binary_parts.is_empty() {
                        content.push(json!({ "type": "text", "text": combined_text }));
                    }
                    for (mt, bytes) in binary_parts {
                        match mt {
                            MediaType::ImagePng | MediaType::ImageJpeg | MediaType::ImageWebp => {
                                content.push(json!({
                                    "type": "image",
                                    "source": {
                                        "type": "base64",
                                        "media_type": mt.mime_str(),
                                        "data": B64.encode(bytes)
                                    }
                                }));
                            }
                            MediaType::Pdf => {
                                content.push(json!({
                                    "type": "document",
                                    "source": {
                                        "type": "base64",
                                        "media_type": mt.mime_str(),
                                        "data": B64.encode(bytes)
                                    }
                                }));
                            }
                            other => {
                                content.push(json!({
                                    "type": "text",
                                    "text": format!(
                                        "[binary attachment omitted for Anthropic Messages API: {}, {} bytes]",
                                        other.mime_str(),
                                        bytes.len()
                                    )
                                }));
                            }
                        }
                    }
                    blocks.push(json!({
                        "type": "tool_result",
                        "tool_use_id": call_id,
                        "is_error": result.status != 0,
                        "content": content
                    }));
                }
                vec![json!({ "role": "user", "content": blocks })]
            }
            LlmProvider::OpenAi => {
                let mut msgs = Vec::with_capacity(results.len() + 1);
                let mut follow_up_images = Vec::new();
                for &(call_id, tool_name, result) in results {
                    let (combined_text, binary_parts) = split_typed_parts(result);
                    let mut note = combined_text;
                    for (mt, bytes) in binary_parts {
                        match mt {
                            MediaType::ImagePng | MediaType::ImageJpeg | MediaType::ImageWebp => {
                                let data_uri =
                                    format!("data:{};base64,{}", mt.mime_str(), B64.encode(bytes));
                                follow_up_images.push(json!({
                                    "type": "image_url",
                                    "image_url": { "url": data_uri }
                                }));
                                if !note.is_empty() {
                                    note.push('\n');
                                }
                                note.push_str(&format!(
                                    "[attached {} ({} bytes) from {tool_name} in next user message]",
                                    mt.mime_str(),
                                    bytes.len()
                                ));
                            }
                            other => {
                                if !note.is_empty() {
                                    note.push('\n');
                                }
                                note.push_str(&format!(
                                    "[binary attachment: {}, {} bytes]",
                                    other.mime_str(),
                                    bytes.len()
                                ));
                            }
                        }
                    }
                    msgs.push(json!({
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": note
                    }));
                }
                if !follow_up_images.is_empty() {
                    let mut user_content = vec![json!({
                        "type": "text",
                        "text": "Multimodal image attachments returned by the previous tool call(s):"
                    })];
                    user_content.extend(follow_up_images);
                    msgs.push(json!({
                        "role": "user",
                        "content": user_content
                    }));
                }
                msgs
            }
        }
    }

    /// Formats a single typed multimodal ZEP [`TypedResultPayload`] into the primary tool-result
    /// message for `provider`. Prefer [`Self::format_tool_results`] when a turn has multiple calls.
    pub fn format_tool_result(
        provider: LlmProvider,
        call_id: &str,
        tool_name: &str,
        result: &TypedResultPayload,
    ) -> Value {
        Self::format_tool_results(provider, &[(call_id, tool_name, result)])
            .into_iter()
            .next()
            .unwrap_or(Value::Null)
    }
}

fn split_typed_parts(result: &TypedResultPayload) -> (String, Vec<(MediaType, &[u8])>) {
    let mut text_segments = Vec::new();
    let mut binary_parts: Vec<(MediaType, &[u8])> = Vec::new();

    for part in &result.parts {
        match part.media_type {
            MediaType::Utf8Text | MediaType::Json | MediaType::MarkdownSkill => {
                let text = String::from_utf8_lossy(&part.data).into_owned();
                if part.is_untrusted {
                    text_segments.push(format!(
                        "<zep_untrusted_tool_output>\n{text}\n</zep_untrusted_tool_output>"
                    ));
                } else {
                    text_segments.push(text);
                }
            }
            mt => {
                binary_parts.push((mt, &part.data));
            }
        }
    }
    (text_segments.join("\n"), binary_parts)
}

/// Gemini's JSON Schema subset rejects empty `properties: {}` and unsupported keywords like
/// `additionalProperties`, `$schema`, and `default`; normalize recursively across nested objects/items.
fn normalize_gemini_schema(schema: &Value) -> Value {
    match schema {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if matches!(k.as_str(), "additionalProperties" | "$schema" | "default") {
                    continue;
                }
                if k == "properties" {
                    if let Value::Object(props) = v {
                        if props.is_empty() {
                            continue;
                        }
                        let mut norm_props = serde_json::Map::new();
                        for (pk, pv) in props {
                            norm_props.insert(pk.clone(), normalize_gemini_schema(pv));
                        }
                        out.insert(k.clone(), Value::Object(norm_props));
                        continue;
                    }
                }
                out.insert(k.clone(), normalize_gemini_schema(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(normalize_gemini_schema).collect()),
        other => other.clone(),
    }
}
