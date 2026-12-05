# Changelog

All notable changes to **ZEP (Zero-copy Execution Protocol)** are documented in this file.

## [2.1.0] — 2026-12-06

### Added
- **Protocol Specification (`spec/SPEC.md`, `spec/CONFORMANCE.md`):** Formal RFC-style ZEP v2.1.0 wire, security, state machine, transport binding, and 12-point conformance specification.
- **Phase 1 (`zep-wire`, `zep-core`):** 32-byte little-endian aligned wire header with hardware `CRC32C`, 14 protocol opcodes, deterministic `SessionFsm`, compact zero-JSON binary codecs, and `CapRegistry`.
- **Phase 2 (`zep-shm`):** Sealed `memfd_create` (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) lock-free SPSC shared-memory rings, `SO_PEERCRED` + `SCM_RIGHTS` FD passing, `eventfd` sleep/wake signaling, and TOCTOU-safe stack-copied header reads.
- **Phase 3 (`zep-sec`):** Pure-Rust `Noise_IK` & `Noise_XX` (`X25519` + `ChaCha20-Poly1305` + `BLAKE3`) with `(epoch, seq)` AEAD nonce/AD binding, replay protection, automatic periodic rekeying, Ed25519 offline-attenuated capability tokens (`zep-cap`), O(1) rate limiting, and constant-time `BLAKE3` schema pinning.
- **Phase 4 (`zep-core`, `zep-shm`):** Credit-based `FlowController` (`WINDOW_UPDATE`), strict 4-lane `PriorityScheduler`, Linux `pidfd_open` peer crash detection (`< 1 ms`), monotonic `epoch` recovery, disk-backed append-only `JobWal` with `RESUME(job_id, offset)` + `idempotency_key` deduplication, and bounded `DagRunner` with `$PREV` piping.
- **Phase 5 (`zep-net`):** Unified transport-agnostic `ZepTransport` trait with `zep+shm://`, `zep+quic://` (`quinn` + TLS 1.3), and `zep+wss://` (`tokio-rustls` + `tokio-tungstenite` binary WebSocket) verified by an identical multi-transport integration suite.
- **Phase 6 (`zep-bridge`, `zep-cli`, `zep-bench`):** Lean 3-tool inbound MCP JSON-RPC 2.0 adapter (`zep_discover`, `zep_schema`, `zep_exec`), outbound MCP & UTCP manifest importers, sandboxed reference `PcNativeWorker`, single-binary `zep` CLI, and live cross-process benchmark + black-box security & chaos suite.
