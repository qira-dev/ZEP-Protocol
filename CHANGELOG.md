# Changelog

All notable changes to **ZEP (Zero-copy Execution Protocol)** are documented in this file.

## [4.0.0] — 2026-12-06

### Added & Upgraded (Complete Standalone MCP & UTCP Replacement — Stages v4.1–v4.4)
- **Stage v4.1 — Language-Neutral Wire, Multimodal Types, Approvals, Pub/Sub & Universal OS SHM:**
  - **`ZEP-Canon` Cross-Language Codec (`zep-wire`):** Added `flags::CODEC_CANON (0x40)` and deterministic little-endian binary encoders/decoders across all core & v4 payloads (`CapIndexPayload`, `CapSchemaResponse`, `ExecRequest`, `ExecDagRequest`, `ResultPayload`, `TypedResultPayload`, `ProgressPayload`, `SubscribePayload`, `EventPayload`, `ApprovalReqPayload`, `ApprovalRespPayload`) plus 1.2M fuzz coverage.
  - **5 New Opcodes & Multimodal `MediaType`:** Added `PROGRESS (0x0F)`, `SUBSCRIBE (0x10)`, `EVENT (0x11)`, `APPROVAL_REQ (0x12)`, `APPROVAL_RESP (0x13)`, `ErrorCode::ApprovalDenied (20)`, `ErrorCode::ApprovalRequired (21)`, and typed `MediaType` (`UTF-8`, `JSON`, `PNG`, `JPEG`, `WEBP`, `PDF`, `WAV`, `OctetStream`, `ArrowIpc`, `MarkdownSkill`) with magic-byte detection in `PcNativeWorker::execute_typed`.
  - **Cryptographic Human-in-the-Loop Approval (`zep-sec`):** Added Ed25519 `sign_approval` / `verify_approval` binding `(approval_id, cap_id, args_blake3, approved, expires_at_unix)`.
  - **Live Resource Pub/Sub (`zep-core`):** Added `SubscriptionBroker` supporting exact, prefix (`/*`), and wildcard (`*`) subscriptions with monotonic revisions and updated the exhaustive 19-opcode `SessionFsm`.
  - **Universal Unix SHM & Minimal BSD/Alpine Shell Fallback (`zep-shm`, `zep-bridge`):** Added cross-Unix `PosixShmSegment` (`shm_open` + `ftruncate` + `mmap` respecting macOS 31-byte `PSHMNAMLEN`) and automatic `bash` → `/bin/sh -c` fallback.
- **Stage v4.2 — Zero-MCP Direct LLM Drivers (`zep-llm`):**
  - Built `#![forbid(unsafe_code)]` direct HTTPS/HTTP LLM drivers for **Gemini**, **Anthropic Claude**, **OpenAI**, and **Ollama/vLLM** (`LiveProviderDriver` over `tokio-rustls` + `webpki-roots`).
  - Added `ProviderProjection` with automatic Direct-vs-Progressive disclosure (`>85%` token savings at 50 tools) and native multimodal mapping (`inlineData`, `image`/`document`, `image_url`).
  - Built `ZepAgentLoop` with mandatory `BLAKE3` pinning and Ed25519 Human-in-the-Loop approval gating on sensitive PC capabilities.
- **Stage v4.3 — Standalone Multi-Transport Daemon (`zepd`) & Standard Discovery (`zep-net`, `zep-daemon`):**
  - Added `GET /.well-known/zep.json` (`ZepDiscoveryManifest`), local zero-config registry (`$XDG_RUNTIME_DIR/zep/services.d/*.json`), and `POST /zep/token` grant-to-`zep-cap` exchange.
  - Built `zepd` serving HTTP discovery, `zep+quic://` (TLS 1.3 + 0-RTT), and `zep+wss://` concurrently with full E2EE, `EXEC_DAG`, Pub/Sub, and cryptographic Approval enforcement.
- **Stage v4.4 — Polyglot SDKs, C-ABI (`libzep`), Golden Vectors & 16-Point Conformance CLI:**
  - Committed **13 normative Golden Binary Test Vectors** (`spec/vectors/*.bin`) verified byte-for-byte in **Rust**, **Python**, **TypeScript/Node.js**, and **C11**.
  - Added `crates/zep-ffi` (`libzep.{so,dylib}` / `zep.dll` + `include/zep.h` + `examples/smoke.c`).
  - Added official zero-dependency **Python SDK** (`sdks/python/` — pure `ZEP-Canon` + `ctypes` `libzep` bindings) and **TypeScript/Node.js SDK** (`sdks/typescript/` — ES module + `.d.ts` + `/.well-known/zep.json` discovery client).
  - Upgraded `zep` CLI with `conformance` (16/16 live normative checks), `daemon`, `discover`, `call`, and `chat`.

## [3.1.0] — 2026-12-06

### Added & Upgraded (Complete 6-Phase Roadmap Alignment)
- **Phase 1 (`zep-wire`, `zep-core`):** Migrated structured binary payloads (`CAP_INDEX`, `CAP_SCHEMA`, `EXEC`, `EXEC_DAG`, `RESULT`) to `rkyv` 0.8 + `bytecheck` validated zero-copy archives (`view()` / `decode()`), expanded fuzz coverage to **1,200,000** random & mutated byte inputs (zero panics), and added exhaustive FSM transition-matrix coverage across all states and opcodes.
- **Phase 2 (`zep-shm`, `zep-wire`):** Implemented `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` immutable `SealedSlab` / `SealedSlabView` + `SlabDescriptor` (`flags::SLAB`) for zero-copy TOCTOU-proof multi-MiB transfers, verified **100,000** cross-process SHM ping-pong frames with zero drops/tears, and verified **> 1 GiB/s** 1 MiB slab throughput.
- **Phase 5 (`zep-net`):** Enabled true TLS 1.3 **QUIC 0-RTT reconnect** (`QuicClientEndpoint::connect_0rtt`, server `max_early_data_size`, `Connecting::into_0rtt()`) verified end-to-end by `quic_0rtt_reconnect_executes_full_zep_suite`.
- **Phase 6 (`zep-bridge`, `zep-cli`, `zep-bench`):**
  - Ported all **13 `PC Control` tools** (`pc_read`, `pc_write`, `pc_edit`, `pc_list`, `pc_grep`, `pc_shell`, `pc_job_start`, `pc_job_status`, `pc_job_logs`, `pc_job_input`, `pc_job_kill`, `pc_sys`, `pc_projects`) plus `ping` onto native ZEP (`PcNativeWorker`, `#![forbid(unsafe_code)]`, rkyv-validated args, process-group job isolation, secret & root-command guards).
  - Added `zep bench` subcommand to `zep-cli`.
  - Expanded `zep-bench` to compare **MCP (Node) vs. MCP (Rust) vs. UTCP vs. ZEP (SHM Plain, Noise_IK E2EE, `F_SEAL_WRITE` SealedSlab, & QUIC 0-RTT)** across **5.00 MiB** binary transfers, live **50-tool LLM token savings (> 85%)**, and **< 5 MiB idle server RSS** with RAII `ChildGuard` cleanup.

## [2.1.0] — 2026-12-06

### Added
- **Protocol Specification (`spec/SPEC.md`, `spec/CONFORMANCE.md`):** Formal RFC-style ZEP v2.1.0 wire, security, state machine, transport binding, and 12-point conformance specification.
- **Phase 1 (`zep-wire`, `zep-core`):** 32-byte little-endian aligned wire header with hardware `CRC32C`, 14 protocol opcodes, deterministic `SessionFsm`, compact zero-JSON binary codecs, and `CapRegistry`.
- **Phase 2 (`zep-shm`):** Sealed `memfd_create` (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) lock-free SPSC shared-memory rings, `SO_PEERCRED` + `SCM_RIGHTS` FD passing, `eventfd` sleep/wake signaling, and TOCTOU-safe stack-copied header reads.
- **Phase 3 (`zep-sec`):** Pure-Rust `Noise_IK` & `Noise_XX` (`X25519` + `ChaCha20-Poly1305` + `BLAKE3`) with `(epoch, seq)` AEAD nonce/AD binding, replay protection, automatic periodic rekeying, Ed25519 offline-attenuated capability tokens (`zep-cap`), O(1) rate limiting, and constant-time `BLAKE3` schema pinning.
- **Phase 4 (`zep-core`, `zep-shm`):** Credit-based `FlowController` (`WINDOW_UPDATE`), strict 4-lane `PriorityScheduler`, Linux `pidfd_open` peer crash detection (`< 1 ms`), monotonic `epoch` recovery, disk-backed append-only `JobWal` with `RESUME(job_id, offset)` + `idempotency_key` deduplication, and bounded `DagRunner` with `$PREV` piping.
- **Phase 5 (`zep-net`):** Unified transport-agnostic `ZepTransport` trait with `zep+shm://`, `zep+quic://` (`quinn` + TLS 1.3), and `zep+wss://` (`tokio-rustls` + `tokio-tungstenite` binary WebSocket) verified by an identical multi-transport integration suite.
- **Phase 6 (`zep-bridge`, `zep-cli`, `zep-bench`):** Lean 3-tool inbound MCP JSON-RPC 2.0 adapter (`zep_discover`, `zep_schema`, `zep_exec`), outbound MCP & UTCP manifest importers, sandboxed reference `PcNativeWorker`, single-binary `zep` CLI, and live cross-process benchmark + black-box security & chaos suite.
