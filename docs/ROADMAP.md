# ZEP — Engineering Roadmap & Completed Milestones (`v7.0.1`)

This document tracks the architectural evolution of **ZEP (Zero-copy Execution Protocol)** from the original 6-phase foundation through standalone MCP/UTCP replacement (`v4.0.0`), adversarial audit hardening (`v5.0.0`), enterprise operations & 3-OS sandboxing (`v6.0.0`), and the full 34-finding security & conformance hardening release (**`v7.0.1`**).

## Release Milestone Summary

| Release | Scope | Verification Status |
| :---: | :--- | :--- |
| **`v2.1.0`** | Phases 1–6 foundation: 32B header + CRC32C, Linux `memfd` SHM, `Noise_IK`/`XX`, `zep-cap`, `FlowController`, `JobWal`, QUIC/WSS, MCP/UTCP bridge | Shipped |
| **`v3.1.0`** | `rkyv`/`bytecheck` zero-copy codecs, `F_SEAL_WRITE` immutable slabs (`>1.6 GiB/s`), QUIC 0-RTT, full 13-tool sandboxed `PcNativeWorker`, head-to-head benchmark matrix | Shipped |
| **`v4.0.0`** | Cross-language `ZEP-Canon` + 13 golden vectors, opcodes `0x0F`–`0x13`, multimodal `MediaType`, standalone `zepd` + `/.well-known/zep.json`, direct zero-MCP `zep-llm` drivers, `libzep` C-ABI, Python & TypeScript SDKs, 16-point `zep conformance` | Shipped |
| **`v5.0.0`** | `ed25519-dalek`/`x25519-dalek 3.0` (0 `cargo audit` advisories), mandatory `ZPOP` Proof-of-Possession, `ZEP-APPROVAL-V2` session-bound approvals, strict TLS 1.3 + `NoiseIkStrikeRegister`, atomic SHM soundness + Apple Silicon 16 KiB parity, fail-closed `zep-llm`, unified remote `ZepClient` (QUIC/WSS/SHM + HTTPS), remote `zep call`/`chat`/`conformance --target`, offline `attenuate-token`, Python `ZepRemoteClient`, and Linux C11 ASAN+UBSAN CI | Shipped |
| **`v6.0.0`** | `hyper 1.x` HTTP server, RFC 5869 `HMAC-BLAKE3`, Zstd payload compression (16 MiB zip-bomb cap), `EXEC_DAG` `$STEP[i]` + `DagPartialFailure`, RFC 8785 JCS schema pinning, `HELLO` capability negotiation + critical-bit TLV, HTTP/2-style `StreamTable` FSM, `CircuitBreaker`, `TenantQuotaTracker`, `ZEP-POLICY-V1` `PolicyEngine`, BLAKE3 hash-chained `AuditLogger` + `zep trace --audit`, dual-key rotation + encrypted `KeyRing` (`ZEP-KEYRING-ENC-V1`), multi-issuer `TrustBundle`, `ApprovalBroker`, `oidc_bearer`, post-quantum hybrid `Noise_IK` (`X25519+ML-KEM-768`), hardened 3-OS `zep service`, `O_NOFOLLOW` symlink-TOCTOU guard, Python `@zep_tool` & TS `defineZepTool` | Shipped |
| **`v7.0.1`** | **Current Release:** Full 34-finding adversarial audit hardening (`F-01`..`F-34`): Noise `REKEY_MAX_NONCE` guard, mandatory post-`HELLO` E2EE, persistent `ZWL2` WAL owner isolation, canonicalized `PolicyEngine`, hardened `systemd`/Windows service rendering, `CircuitBreaker` probe timeout + DAG wiring, persistent lock-ordered `ZEP-AUDIT-V2` hash chain, per-chunk Zstd streaming, authenticated `NoiseIkStrikeRegister`, `HELLO` capability & cipher-suite negotiation, Noise §9.2 `MixKeyAndHash` hybrid IK, `is_untrusted` LLM taint boundaries, Python BLAKE3 `@zep_tool` + no-redirect discovery, and full spec-vs-code parity | **Shipped & All Gates Verified** |

---

## Original 6-Phase Foundation (All Completed)

---

## Phase Overview

```mermaid
flowchart LR
    P1["Phase 1\nWire + FSM\n(zep-wire, zep-core)"] --> P2["Phase 2\nLocal SHM IPC\n(zep-shm)"]
    P2 --> P3["Phase 3\nSecurity + E2EE\n(zep-sec)"]
    P3 --> P4["Phase 4\nRecovery + Flow Control\n(WAL, Credits, DAG)"]
    P4 --> P5["Phase 5\nRemote QUIC/TLS\n(zep-net)"]
    P5 --> P6["Phase 6\nMCP/UTCP Bridge + Benchmarks\n(zep-bridge, zep-cli)"]
```

---

## Phase 1 — Wire Format & Strict State Machine (`zep-wire`, `zep-core`)
**Goal:** Lock down the binary protocol contract and deterministic FSM with zero network/OS dependencies.

- **Deliverables:**
  - Exact 32-byte little-endian frame header encoder/decoder with hardware `crc32c` validation.
  - All 14 opcodes (`HELLO` through `CLOSE`) and structured error code table.
  - Validated zero-copy payloads (`rkyv` + `bytecheck`) for `CAP_INDEX`, `CAP_SCHEMA`, `EXEC`, `EXEC_DAG`, `RESULT`.
  - Pure-Rust finite state machine rejecting all illegal state transitions.
- **Exit Criteria:**
  - 100% unit test coverage on header round-trips, corrupt-CRC rejection, and invalid FSM transitions.
  - Fuzzing (`cargo-fuzz` / property tests) runs 1M+ random byte inputs with zero panics or OOMs.

---

## Phase 2 — Local Shared-Memory IPC (`zep-shm`)
**Goal:** Achieve ultra-low-latency local communication between host and worker processes on Linux.

- **Deliverables:**
  - `memfd_create` + `F_SEAL_SHRINK | F_SEAL_GROW` ring allocator with cache-line-aligned `head`/`tail` atomics.
  - Unix Domain Socket bootstrap with `SO_PEERCRED` verification and `SCM_RIGHTS` FD passing.
  - `eventfd` sleep/wake signaling (zero syscalls during active bursts).
  - TOCTOU-safe consumer read path (stack-copied header validation + sealed immutable slabs for large blobs).
- **Exit Criteria:**
  - Two separate OS processes exchange 100,000 ping-pong frames with zero dropped or torn frames.
  - Measured p50 local round-trip latency **< 10 microseconds** and throughput **> 1 GiB/s** for 1 MiB payloads.

---

## Phase 3 — Cryptography, E2EE & Capability Security (`zep-sec`)
**Goal:** Make security non-optional and solve MCP's tool-poisoning / rug-pull / over-permissioning flaws.

- **Deliverables:**
  - `Noise_IK` & `Noise_XX` handshake (`snow` or clean `x25519-dalek` + `chacha20poly1305` + `blake3`) with periodic rekeying.
  - Ed25519 attenuated capability token format (`zep-cap`) with path/scope/timeout/rate constraints and expiry.
  - `BLAKE3` schema-hash pinning enforced inside `EXEC` / `EXEC_DAG` handlers.
- **Exit Criteria:**
  - Automated security test suite proves: modified schema triggers `ERR_SCHEMA_DRIFT`, tampered ciphertext fails AEAD, replayed `seq` rejected, attenuated token cannot escalate scope.

---

## Phase 4 — Crash Recovery, Flow Control & DAG Execution (`zep-core`)
**Goal:** Production resilience under crashes, slow consumers, and multi-step agent workloads.

- **Deliverables:**
  - Credit-based flow control (`WINDOW_UPDATE`) at connection & stream levels + strict priority lane scheduler (`CONTROL` preempts `BULK_STREAM`).
  - `pidfd_open` peer crash detection, monotonic `epoch` increment, and clean ring reclamation.
  - Append-only WAL for long-running background jobs + `RESUME(job_id, offset)` reattachment + `idempotency_key` deduplication.
  - Bounded `EXEC_DAG` server-side pipeline runner (execute multi-step tool chains in 1 round-trip).
- **Exit Criteria:**
  - Chaos test kills worker with `SIGKILL` mid-transfer; coordinator detects death in < 50 ms, reclaims resources with zero hang, and client resumes cleanly.
  - Backpressure test streams 200 MiB to a deliberately throttled consumer while keeping server RSS under 20 MiB.

---

## Phase 5 — Remote QUIC & TLS/WebSocket Transport (`zep-net`)
**Goal:** Run the exact same ZEP protocol across LAN, VPS, and Cloudflare tunnels.

- **Deliverables:**
  - QUIC transport (`quinn`) mapping ZEP streams 1:1 onto QUIC streams with 0-RTT reconnect.
  - Binary WebSocket-over-TLS fallback (`tokio-tungstenite`) for HTTP-only reverse proxies (e.g., Cloudflare Tunnel).
  - Unified `ZepTransport` trait so higher layers are completely transport-agnostic.
- **Exit Criteria:**
  - Same integration test suite passes identically over `zep+shm://`, `zep+quic://`, and `zep+wss://`.

---

## Phase 6 — Compatibility Bridge, PC-Control Migration & Benchmarks (`zep-bridge`, `zep-cli`)
**Goal:** Make ZEP immediately usable with Claude, ChatGPT, Gemini, and existing tools—and prove gains with numbers.

- **Deliverables:**
  - `zep-bridge` inbound adapter: exposes ZEP workers as a lean MCP server (2–3 progressive discovery + batch tools) so existing web/desktop AI clients work immediately.
  - `zep-bridge` outbound adapter: imports existing MCP servers and UTCP manifests as ZEP capabilities.
  - Reference worker: port the 13 `PC Control` tools onto native ZEP as the first real production workload.
  - `zep bench`: head-to-head reproducible benchmark suite comparing **MCP (Node) vs. MCP (Rust) vs. UTCP vs. ZEP (SHM & QUIC)**.
- **Exit Criteria (Target Numbers to Verify):**
  - Local tool call p50 latency: **< 15 µs** (SHM) vs. ~4–9 ms (Rust HTTP MCP).
  - 50-tool catalog LLM context overhead: **> 85% token reduction** via progressive capability index + `EXEC_DAG`.
  - Binary payload transfer (5 MiB image/PDF): **zero Base64 inflation**, > 5x faster end-to-end than JSON-RPC.
  - Idle server RSS: **< 5 MiB**.
