#![forbid(unsafe_code)]

//! Native LLM Provider Projection & Zero-MCP Agent Runtime (`zep-llm`).
//!
//! Connects any LLM API (**Gemini**, **Anthropic Claude**, **OpenAI**, **Ollama/vLLM**) directly
//! to native ZEP capabilities without MCP or UTCP:
//! - Automatic **Direct vs. Progressive Mode** (`<= 8` caps projected directly; `> 8` caps switch
//!   to 3 ultra-lean `zep_search` / `zep_inspect` / `zep_run_dag` meta-tools saving `> 85%` tokens).
//! - Native multimodal pass-through (`MediaType::ImagePng`, `ImageJpeg`, `Pdf`, `AudioWav`) into
//!   each provider's native multimodal content blocks with zero protocol-layer Base64 bloat.
//! - Built-in [`ZepAgentLoop`] enforcing `BLAKE3` schema pinning, `Ed25519` capability scopes,
//!   and cryptographic `APPROVAL_REQ` / `APPROVAL_RESP` human-in-the-loop gating.

pub mod agent;
pub mod http_client;
pub mod projection;

pub use agent::{
    ApprovalDecision, ApprovalHook, LlmDriver, LlmToolCall, LlmTurnResponse, MockLlmDriver,
    TurnMetrics, ZepAgentLoop,
};
pub use http_client::{LiveProviderConfig, LiveProviderDriver};
pub use projection::{LlmProvider, ProjectionMode, ProviderProjection};
