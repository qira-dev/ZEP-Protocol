#![forbid(unsafe_code)]

//! Phase 6 Compatibility Bridge & Reference Native ZEP Worker:
//! - `inbound`: Lean 3-tool MCP JSON-RPC 2.0 inbound adapter (`zep_discover`, `zep_schema`, `zep_exec`)
//!   reducing 50-tool LLM context overhead by >85%.
//! - `outbound`: Imports legacy MCP `tools/list` and UTCP manifests into native ZEP `CapRegistry`
//!   with automatic `BLAKE3` schema-hash pinning.
//! - `pc_worker`: Safe, sandboxed native ZEP capability worker (`ping`, `pc_list`, `pc_read`, `pc_grep`, `pc_sys`).

pub mod inbound;
pub mod outbound;
pub mod pc_worker;

pub use inbound::McpInboundBridge;
pub use outbound::{import_mcp_tools_json, import_utcp_manifest_json, ImportSummary};
pub use pc_worker::PcNativeWorker;
