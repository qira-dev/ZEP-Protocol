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

    /// Formats a typed multimodal ZEP [`TypedResultPayload`] straight into the provider's native
    /// tool-result message (supporting raw PNG/JPEG/WebP/PDF/WAV pass-through without dumping
    /// binary bytes into text strings).
    pub fn format_tool_result(
        provider: LlmProvider,
        call_id: &str,
        tool_name: &str,
        result: &TypedResultPayload,
    ) -> Value {
        let mut text_segments = Vec::new();
        let mut binary_parts: Vec<(MediaType, &[u8])> = Vec::new();

        for part in &result.parts {
            match part.media_type {
                MediaType::Utf8Text | MediaType::Json | MediaType::MarkdownSkill => {
                    text_segments.push(String::from_utf8_lossy(&part.data).into_owned());
                }
                mt => {
                    binary_parts.push((mt, &part.data));
                }
            }
        }
        let combined_text = text_segments.join("\n");

        match provider {
            LlmProvider::Gemini => {
                let mut parts = vec![json!({
                    "functionResponse": {
                        "name": tool_name,
                        "response": {
                            "status": result.status,
                            "output": combined_text,
                            "attachments": binary_parts.len()
                        }
                    }
                })];
                for (mt, bytes) in binary_parts {
                    parts.push(json!({
                        "inlineData": {
                            "mimeType": mt.mime_str(),
                            "data": B64.encode(bytes)
                        }
                    }));
                }
                json!({ "role": "user", "parts": parts })
            }
            LlmProvider::Anthropic => {
                let mut content = Vec::new();
                if !combined_text.is_empty() || binary_parts.is_empty() {
                    content.push(json!({ "type": "text", "text": combined_text }));
                }
                for (mt, bytes) in binary_parts {
                    let block_type = match mt {
                        MediaType::ImagePng | MediaType::ImageJpeg | MediaType::ImageWebp => {
                            "image"
                        }
                        MediaType::Pdf => "document",
                        _ => "document",
                    };
                    content.push(json!({
                        "type": block_type,
                        "source": {
                            "type": "base64",
                            "media_type": mt.mime_str(),
                            "data": B64.encode(bytes)
                        }
                    }));
                }
                json!({
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": call_id,
                        "is_error": result.status != 0,
                        "content": content
                    }]
                })
            }
            LlmProvider::OpenAi => {
                if binary_parts.is_empty() {
                    json!({
                        "role": "tool",
                        "tool_call_id": call_id,
                        "name": tool_name,
                        "content": combined_text
                    })
                } else {
                    let mut content = Vec::new();
                    if !combined_text.is_empty() {
                        content.push(json!({ "type": "text", "text": combined_text }));
                    }
                    for (mt, bytes) in binary_parts {
                        let data_uri =
                            format!("data:{};base64,{}", mt.mime_str(), B64.encode(bytes));
                        content.push(json!({
                            "type": "image_url",
                            "image_url": { "url": data_uri }
                        }));
                    }
                    json!({
                        "role": "tool",
                        "tool_call_id": call_id,
                        "name": tool_name,
                        "content": content
                    })
                }
            }
        }
    }
}

/// Gemini's JSON Schema subset rejects empty `properties: {}` on some API versions unless omitted
/// or populated; normalize cleanly while preserving required/property types.
fn normalize_gemini_schema(schema: &Value) -> Value {
    let mut out = schema.clone();
    if let Some(obj) = out.as_object_mut() {
        if obj
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|p| p.is_empty())
        {
            obj.remove("properties");
        }
    }
    out
}
