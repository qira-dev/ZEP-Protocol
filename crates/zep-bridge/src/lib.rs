#![forbid(unsafe_code)]

//! Phase 6 Compatibility Bridge & Reference Native ZEP Worker:
//! - `inbound`: Lean 3-tool MCP JSON-RPC 2.0 inbound adapter (`zep_discover`, `zep_schema`, `zep_exec`)
//!   reducing 50-tool LLM context overhead by >85%.
//! - `outbound`: Imports legacy MCP `tools/list` and UTCP manifests into native ZEP `CapRegistry`
//!   with automatic `BLAKE3` schema-hash pinning.
//! - `pc_worker`: Complete native ZEP port of all 13 `PC Control` tools (`pc_read`, `pc_write`,
//!   `pc_edit`, `pc_list`, `pc_grep`, `pc_shell`, `pc_job_start`, `pc_job_status`, `pc_job_logs`,
//!   `pc_job_input`, `pc_job_kill`, `pc_sys`, `pc_projects`) plus `ping`, using `#![forbid(unsafe_code)]`,
//!   rkyv `bytecheck`-validated arguments, strict root sandboxing, and secret/root guards.

pub mod inbound;
pub mod outbound;
pub mod pc_args;
pub mod pc_guard;
pub mod pc_jobs;
pub mod pc_worker;

pub use inbound::McpInboundBridge;
pub use outbound::{import_mcp_tools_json, import_utcp_manifest_json, ImportSummary};
pub use pc_args::{
    PcEditArgs, PcGrepArgs, PcJobInputArgs, PcJobKillArgs, PcJobLogsArgs, PcJobStartArgs,
    PcJobStatusArgs, PcListArgs, PcProjectsArgs, PcReadArgs, PcShellArgs, PcSysArgs, PcWriteArgs,
    RICH_TAG,
};
pub use pc_worker::{
    ExecConstraintInfo, PcNativeWorker, CAP_PC_EDIT, CAP_PC_GREP, CAP_PC_JOB_INPUT,
    CAP_PC_JOB_KILL, CAP_PC_JOB_LOGS, CAP_PC_JOB_START, CAP_PC_JOB_STATUS, CAP_PC_LIST,
    CAP_PC_PROJECTS, CAP_PC_READ, CAP_PC_SHELL, CAP_PC_SYS, CAP_PC_WRITE, CAP_PING,
};
