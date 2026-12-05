# Changelog

All notable changes to **ZEP (Zero-copy Execution Protocol)** are documented in this file.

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
